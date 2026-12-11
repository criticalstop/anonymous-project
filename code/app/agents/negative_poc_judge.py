from __future__ import annotations

import difflib
import json
import logging
import traceback
from typing import List

from pydantic import BaseModel, Field, ValidationError
from pydantic_ai import Agent, ModelRetry, RunContext
from pydantic_ai.models import ModelSettings

from app.agent_utils import (
    _classify_validation_error,
    local_output_type,
    parse_literal_output,
    run_output_checked,
)
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import build_tool_logging_hooks, log_stage
from app.models import (
    NegativePocCandidateObservation,
    NegativePocJudgeResult,
    VulnerabilityDocumentAnalysis,
    VulnerabilityIntel,
)

logger = logging.getLogger("poc2rule")

_DIFF_LIMIT = 24_000


class NegativePocJudgeDeps(BaseModel):
    """Trusted judge inputs and deterministic tool-call receipts."""

    positive_source: str
    candidate_sources: dict[str, str] = Field(default_factory=dict)
    inspected_candidate_labels: set[str] = Field(default_factory=set)


def _coerce_negative_poc_judge_output(output: str):
    try:
        lst = json.loads(output)
        if not isinstance(lst, list):
            return (None, "parse")
        models = [NegativePocJudgeResult.model_validate(item) for item in lst]
        return (models, "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        parsed = parse_literal_output(output)
        if isinstance(parsed, list):
            try:
                models = [NegativePocJudgeResult.model_validate(item) for item in parsed]
                return (models, "ok")
            except ValidationError as e:
                return (None, _classify_validation_error(e))
        logger.warning("negative_poc_judge: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_negative_poc_judge(raw: str) -> list[NegativePocJudgeResult]:
    return [
        NegativePocJudgeResult(
            candidate_label="FAILED",
            is_passed=False,
            failure_reason="unstructured output",
        )
    ]


class NegativePocJudgeInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    positive_poc_source: str
    candidates: list[NegativePocCandidateObservation]
    vulnerability_intel: VulnerabilityIntel | None = None
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None
    negative_poc_sources: dict[str, str] = Field(default_factory=dict, exclude=True)


def _candidate_brief(candidate: NegativePocCandidateObservation) -> str:
    """Compact per-candidate digest that foregrounds the WIRE bytes.

    The discriminator must judge by the request actually captured on the wire,
    so the payload_excerpt is surfaced verbatim (trimmed) before any other field.
    """
    capture = candidate.victim_capture_result
    wire = (capture.payload_excerpt if capture else "") or ""
    wire_brief = wire[:2000] + ("..." if len(wire) > 2000 else "")
    return (
        f"candidate: {candidate.candidate_label}\n"
        f"declared_strategy: {candidate.strategy or '(none)'}\n"
        f"deweaponization_note: {candidate.deweaponization_note or '(none)'}\n"
        f"WIRE CAPTURE (authoritative):\n{wire_brief or '(no HTTP traffic captured)'}\n"
    )


PROMPT = """
You are an independent negative-traffic reviewer for IDS false-positive testing.

You review a weaponized PoC and multiple derived negative PoC candidates, and issue a per-candidate ACCEPT/REJECT verdict. Each candidate carries the ACTUAL HTTP traffic captured on the wire (`victim_capture_result.payload_excerpt`). Complete negative PoC source is intentionally withheld from the prompt.

# Required review procedure
1. Before issuing any verdict, call `inspect_negative_poc_diff` once for every
   candidate label listed below. The tool returns the trusted unified diff
   from the positive PoC source to that candidate. The controller rejects a
   verdict when any candidate's diff was not inspected.
2. Use the diff to understand the source-level change, and use the candidate's
   captured wire bytes as the authoritative evidence of what the candidate
   actually sent.

The generator declares a strategy to explain its intended boundary, but the
declaration is not evidence. The diff explains the source-level change, while
the candidate's captured requests are the authoritative evidence of what the
candidate actually sent. Do not infer a transformation category from keywords.

SEMANTIC DEFINITION [CRITICAL]: A valid negative PoC is non-exploitable in the target application's semantic context. It is not required to remove every attack-looking byte from the wire. Attack-looking bytes retained in a different endpoint, parameter, body field, header, or protocol location may be a valid sink-boundary negative when that location does not reach the positive PoC's effective vulnerable sink. The opposite is also required: changing only the value, encoding, quoting, or command while still reaching the same effective sink is replay and must be rejected.

These sink-aware rules override loaded skill wording that says to keep the positive's parameter name, only vary the value, or categorically reject every residual attack atom.

Judgment rules:
1. NECESSARY-CONDITION TEST [CRITICAL]. From the positive PoC source,
   candidate diff, CVE description, and vulnerability evidence, identify the
   necessary conditions for the exploit to occur: required method/route,
   effective sink, attack grammar, consumed parameter or field, parser/media
   type, privilege state, and any required ordering or interaction. Normalize
   percent/backslash encoding before comparing.
2. ACCEPT only when at least one necessary exploit condition is false in the
   candidate wire request and the application-semantic boundary is supported by
   the PoC or vulnerability evidence. Attack-looking bytes may remain when they
   no longer satisfy all necessary conditions.
3. REJECT when every necessary condition still holds and the attack can still
   occur, even if a value, command, filename, credential, encoding, quoting,
   whitespace, parameter order, wrapper, or declared strategy changed.
4. PRIVILEGE-ENDPOINT REPLAY IS STILL THE ATTACK. If the candidate still performs the same state-changing request against the positive's privileged endpoint (e.g. `POST /api/users/admin/init` with a password, password-reset, user-creation) — even with a different value — it can trigger the vulnerability on a real target. Reject it. A probe may check endpoint existence but must NOT complete the state-changing request.
5. A near-miss negative should still share enough method/path/request layout or safe vocabulary to test rule over-breadth. Too little shared surface is not useful.
6. Field requirements:
   - For ACCEPTED (passed) candidates: `is_passed` MUST be `true` and `failure_reason` should be left completely empty (`""`).
   - For REJECTED (failed) candidates: `is_passed` MUST be `false`. `failure_reason`
     MUST be a self-contained natural-language explanation of why the candidate
     fails and the exact mutation needed to pass. Quote the offending wire bytes
     when useful. Do NOT output classification labels or separate atom lists.
   - You MUST return EXACTLY ONE result object per `candidate_label`, covering every candidate.
""".strip()


agent = Agent(
    build_llm_model(),
    deps_type=NegativePocJudgeDeps,
    output_type=local_output_type(List[NegativePocJudgeResult]),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.1, timeout=settings.llm_timeout),
    capabilities=[build_tool_logging_hooks("neg_poc_judge")],
    retries=3
)


def _preview(value: str, limit: int) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    return value[:limit] + "\n... [truncated by controller]", True


@agent.tool
def inspect_negative_poc_diff(
    ctx: RunContext[NegativePocJudgeDeps],
    candidate_label: str,
) -> dict:
    """Return only the trusted positive-to-negative unified source diff."""

    source = ctx.deps.candidate_sources.get(candidate_label)
    if source is None:
        return {
            "ok": False,
            "candidate_label": candidate_label,
            "error": "unknown candidate label; no trusted source is available",
        }

    diff = "".join(
        difflib.unified_diff(
            ctx.deps.positive_source.splitlines(keepends=True),
            source.splitlines(keepends=True),
            fromfile="positive_poc.py",
            tofile=f"{candidate_label}.py",
            n=5,
        )
    )
    diff, truncated = _preview(diff, _DIFF_LIMIT)
    ctx.deps.inspected_candidate_labels.add(candidate_label)
    return {
        "ok": True,
        "candidate_label": candidate_label,
        "unified_diff": diff or "(no source-level differences)",
        "diff_truncated": truncated,
    }


def validate_negative_poc_judge_output(
    ctx: RunContext[NegativePocJudgeDeps],
    output: List[NegativePocJudgeResult],
) -> List[NegativePocJudgeResult]:
    expected_labels = set(ctx.deps.candidate_sources)
    missing_diffs = sorted(expected_labels - ctx.deps.inspected_candidate_labels)
    if missing_diffs:
        raise ModelRetry(
            "inspect_negative_poc_diff must be called for every candidate before "
            "a verdict; missing: " + ", ".join(missing_diffs)
        )

    output_labels = [item.candidate_label for item in output]
    if len(output_labels) != len(expected_labels) or set(output_labels) != expected_labels:
        raise ModelRetry(
            "return exactly one verdict per candidate_label; expected: "
            + ", ".join(sorted(expected_labels))
        )

    for item in output:
        if item.is_passed and item.failure_reason.strip():
            raise ModelRetry(
                "an accepted candidate must leave failure_reason empty"
            )
        if not item.is_passed and not item.failure_reason.strip():
            raise ModelRetry(
                "a rejected candidate requires a concrete failure_reason"
            )
    return output


async def judge_negative_poc(neg_pocs: NegativePocJudgeInput) -> List[NegativePocJudgeResult]:
    log_stage("agent_negative_poc_judge_input", "ok", neg_pocs.model_dump())
    output = await run_output_checked(
        agent,
        f"""
        CVE: {neg_pocs.cve_id}
        {neg_pocs.cve_description}

        Vulnerability intelligence:
        {neg_pocs.vulnerability_intel.model_dump_json(indent=2) if neg_pocs.vulnerability_intel else 'none'}

        Structured vulnerability document:
        {neg_pocs.vulnerability_document.model_dump_json(indent=2) if neg_pocs.vulnerability_document else 'none'}

        Positive PoC source:
        {neg_pocs.positive_poc_source}

        Candidate observations:
        {"\n".join(_candidate_brief(c) for c in neg_pocs.candidates)}

        Use `inspect_negative_poc_diff` for every candidate before returning the
        verdict. The full negative PoC source is intentionally withheld; rely on
        the returned diff and the captured wire evidence.

        """.strip(),
        agent_name="neg_poc_judge",
        coerce=_coerce_negative_poc_judge_output,
        fallback=_failed_negative_poc_judge,
        output_validator=validate_negative_poc_judge_output,
        deps=NegativePocJudgeDeps(
            positive_source=neg_pocs.positive_poc_source,
            candidate_sources=neg_pocs.negative_poc_sources,
        ),
    )
    log_stage("agent_negative_poc_judge_output", "ok", None, ";".join(o.model_dump_json() for o in output))
    return output
