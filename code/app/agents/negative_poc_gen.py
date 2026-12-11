from __future__ import annotations

import ast
import json
import logging
import traceback

from pydantic import BaseModel, Field, ValidationError
from pydantic_ai import Agent, ModelRetry, RunContext
from pydantic_ai.models import ModelSettings

from app.agent_utils import (
    _classify_validation_error,
    local_output_type,
    parse_key_value_output,
    run_output_checked,
)
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import build_tool_logging_hooks, log_stage
from app.models import (
    CandidateGenerationStatus,
    ExploitCandidate,
    NegativePocGenerationResult,
    NegativePocStrategy,
    PocExecutionPlan,
    VulnerabilityDocumentAnalysis,
    VulnerabilityIntel,
)
from app.paths import SKILLS_ROOT
from app.tools.guarded_skills import GuardedSkillsToolset

logger = logging.getLogger("poc2rule")


NEGATIVE_POC_STRATEGY_BY_SKILL: dict[str, NegativePocStrategy] = {
    strategy.value.replace("_", "-"): strategy
    for strategy in NegativePocStrategy
}


class NegativePocGenDeps(BaseModel):
    blocked_skill_names: frozenset[str] = Field(default_factory=frozenset)
    loaded_skill_names: set[str] = Field(default_factory=set)


negative_skills = GuardedSkillsToolset(
    directories=[str(SKILLS_ROOT / "negative-poc-gen")],
    exclude_tools=["read_skill_resource", "run_skill_script"],
    max_skills_per_run=1,
)


class NegativePocGenInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    exploit: ExploitCandidate
    positive_poc_source: str
    positive_execution_plan: PocExecutionPlan
    vulnerability_intel: VulnerabilityIntel | None = None
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None
    passed_candidate_notes: list[str] = Field(default_factory=list)
    failed_neg_pocs: list[dict[str, str]] = Field(default_factory=list)


PROMPT = """
You are an independent security test-data generator creating at most ONE
highly deceptive negative PoC sample (near miss) for IDS false-positive testing.

# Selection procedure
1. Call `list_skills` once. Its response is the complete set exposed for this
   run and may intentionally exclude transformations already accepted or
   exhausted by the controller.
2. Choose at most ONE skill whose description and applicability conditions fit
   the positive PoC and captured evidence. Do not inspect or guess skills omitted
   from the current list.
3. Call `load_skill` for that exact skill and follow its transformation.
4. Return `status=no_applicable_candidate` with a concrete reason when no
   visible skill applies. Otherwise return `status=candidate`, one complete
   negative Python source, its exact selected skill name, and a boundary note.

SEMANTIC DEFINITION [CRITICAL]: A negative PoC is application-semantically non-exploitable,
not merely a request with no attack-looking bytes. It may
retain the positive's attack token when that token is moved to a different
endpoint, parameter, body field, header, or protocol location that does not reach
the positive's effective vulnerable sink. Attacks against the same effective sink,
including the same sink reached by another value or encoding, are still
replay and are invalid. Do not require the same parameter name when the evidence
shows that the renamed parameter no longer reaches the vulnerable operation.

The generated source must:
- preserve the positive's execution contract and command-line behavior;
- destroy at least one necessary exploit condition at the effective sink;
- remain realistic and structurally related enough to expose rule over-breadth;
- avoid state-changing replay against privileged endpoints;
- never use malformed source or invented dependencies;
- keep attack-looking bytes only when the loaded skill explains a concrete
  non-triggering sink boundary.

Previous rejected reasons are requirements, not suggestions. Do not repeat a
rejected pattern.

Output fields:
- `status`: `candidate` or `no_applicable_candidate`.
- `reason`: concise applicability reason, or the reason no skill applies.
- `selected_skill`: exact current-list skill name for a candidate; empty for a
  no-applicable result.
- `candidate_source`: complete negative Python source for a candidate.
- `candidate_note`: concrete de-weaponization boundary note for a candidate.
""".strip()


agent = Agent(
    build_llm_model(),
    deps_type=NegativePocGenDeps,
    output_type=local_output_type(NegativePocGenerationResult),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
    capabilities=[build_tool_logging_hooks("neg_poc_gen")],
    toolsets=[negative_skills],
    retries=3,
)


def _coerce_negative_poc_gen_output(output: str):
    try:
        return (NegativePocGenerationResult.model_validate(json.loads(output)), "ok")
    except ValidationError as exc:
        return None, _classify_validation_error(exc)
    except Exception:
        loose = parse_key_value_output(
            output,
            {"status", "reason", "selected_skill", "candidate_source", "candidate_note"},
        )
        if loose:
            try:
                return (NegativePocGenerationResult.model_validate(loose), "ok")
            except ValidationError as exc:
                return None, _classify_validation_error(exc)
        logger.warning(
            "negative_poc_gen: failed to coerce output:\n%s",
            traceback.format_exc(),
        )
        return None, "parse"


def _failed_negative_poc_gen(raw: str) -> NegativePocGenerationResult:
    return NegativePocGenerationResult(
        status=CandidateGenerationStatus.candidate,
        reason=f"negative_poc_gen returned invalid output: {raw[:500]}",
    )


def _fallback_note(source: str) -> str:
    try:
        docstring = ast.get_docstring(ast.parse(source))
    except SyntaxError:
        docstring = None
    if docstring:
        return " ".join(docstring.split())[:500]
    comments = [
        line.lstrip("# ").strip()
        for line in source.splitlines()
        if line.lstrip().startswith("#") and not line.lstrip().startswith("#!")
    ]
    return " ".join(comments[:4])[:500] if comments else "negative exploit trigger removed"


def validate_negative_poc_output(
    ctx: RunContext[NegativePocGenDeps],
    output: NegativePocGenerationResult,
) -> NegativePocGenerationResult:
    if output.status == CandidateGenerationStatus.no_applicable_candidate:
        if not output.reason.strip():
            raise ModelRetry(
                "`no_applicable_candidate` requires a concrete reason explaining "
                "why none of the currently visible skills applies."
            )
        if output.selected_skill.strip() or output.candidate_source.strip():
            raise ModelRetry(
                "a no-applicable result must leave `selected_skill` and "
                "`candidate_source` empty"
            )
        return output

    if not output.selected_skill.strip():
        raise ModelRetry("a candidate requires `selected_skill`")
    if output.selected_skill in ctx.deps.blocked_skill_names:
        raise ModelRetry(
            "`selected_skill` is not visible in this run; select from the current "
            "`list_skills` result"
        )
    if output.selected_skill not in ctx.deps.loaded_skill_names:
        raise ModelRetry(
            "load the selected skill with `load_skill` before returning a candidate"
        )
    if output.selected_skill not in NEGATIVE_POC_STRATEGY_BY_SKILL:
        raise ModelRetry(
            "`selected_skill` does not map to a supported negative-PoC transformation"
        )
    if not output.candidate_source.strip():
        raise ModelRetry("`candidate_source` is empty")
    try:
        compile(output.candidate_source, "<neg_poc>", "exec")
    except SyntaxError as exc:
        raise ModelRetry(
            f"`candidate_source` has a syntax error at line {exc.lineno}: {exc.msg}. "
            "Return the complete corrected source."
        ) from exc
    if not output.candidate_note.strip():
        output.candidate_note = _fallback_note(output.candidate_source)
    return output


async def generate_negative_poc(
    payload: NegativePocGenInput,
    *,
    blocked_skill_names: frozenset[str] | set[str] = frozenset(),
) -> NegativePocGenerationResult:
    deps = NegativePocGenDeps(
        blocked_skill_names=frozenset(blocked_skill_names),
    )
    log_stage(
        "agent_negative_poc_gen_input",
        "ok",
        {**payload.model_dump(), "blocked_skill_count": len(deps.blocked_skill_names)},
    )

    passed_notes_context = ""
    if payload.passed_candidate_notes:
        passed_notes_context = (
            "Already accepted negative boundaries. The new candidate must remain "
            "semantically distinct from all of them:\n"
            + "\n".join(f"- {note}" for note in payload.passed_candidate_notes)
        )

    failed_feedback_context = ""
    if payload.failed_neg_pocs:
        failed_lines = []
        for item in payload.failed_neg_pocs:
            reason = item.get("failed_reason", "")
            source = item.get("negative_poc_source", "")
            failed_lines.append(f"Rejected reason: {reason}\nSource:\n{source}")
        failed_feedback_context = (
            "The previous candidate was rejected. Correct every concrete defect "
            "below and do not reproduce the same rejected boundary:\n"
            + "\n\n".join(failed_lines)
        )

    output = await run_output_checked(
        agent,
        f"""
        CVE: {payload.cve_id}
        {payload.cve_description}

        Exploit metadata: {payload.exploit.model_dump_json(indent=2)}
        Positive execution plan: {payload.positive_execution_plan.model_dump_json(indent=2)}
        Vulnerability intelligence: {payload.vulnerability_intel.model_dump_json(indent=2,include={"summary","attack_vector","affected_products","trigger_conditions"}) if payload.vulnerability_intel else 'none'}
        Structured vulnerability document: {payload.vulnerability_document.model_dump_json(indent=2,include={"title","product","component","overview","detection_boundary"}) if payload.vulnerability_document else 'none'}

        {passed_notes_context}

        {failed_feedback_context}

        Positive PoC source:
        {payload.positive_poc_source}
        """.strip(),
        agent_name="neg_poc_gen",
        coerce=_coerce_negative_poc_gen_output,
        fallback=_failed_negative_poc_gen,
        deps=deps,
        output_validator=validate_negative_poc_output,
    )
    log_stage("agent_negative_poc_gen_output", "ok", None, output.model_dump())
    return output
