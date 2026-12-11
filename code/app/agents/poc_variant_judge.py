from __future__ import annotations

import difflib
import json
import logging

from pydantic import BaseModel, ValidationError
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
    PocExecutionPlan,
    PocMutationSpec,
    PocVariantGenerationResult,
    PocVariantJudgeResult,
    VulnerabilityDocumentAnalysis,
)
from app.tools.poc_mutation import verify_capture_invariants

logger = logging.getLogger("poc2rule")

_SOURCE_PREVIEW_LIMIT = 24_000
_DIFF_LIMIT = 24_000


class PocVariantJudgeDeps(BaseModel):
    """Trusted controller inputs and receipts from deterministic judge tools."""

    original_source: str
    variant_source: str
    original_capture: str
    variant_capture: str
    spec: PocMutationSpec
    generation_result: PocVariantGenerationResult
    diff_tool_called: bool = False
    capture_tool_called: bool = False
    capture_contract_ok: bool = False
    capture_contract_reason: str = ""


class PocVariantJudgeInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    original_source: str
    variant_source: str
    original_captured_payload: str = ""
    variant_captured_payload: str = ""
    execution_plan: PocExecutionPlan
    spec: PocMutationSpec
    generation_result: PocVariantGenerationResult
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None


PROMPT = """
You are an independent semantic-equivalence reviewer for IDS robustness test
variants. You review one complete generated Python PoC, but you do not generate
or repair it.

# Required review procedure
1. Call `inspect_variant_diff` to inspect the trusted original source, complete
   variant source, and unified diff.
2. Call `validate_capture_contract` with the EXACT runtime `PocMutationSpec`
   built from the agent-selected skill. This deterministic tool compares the original and variant
   wire captures for request count, order, method, route, and query semantics.

The controller rejects your verdict if any required tool was not called with
the selected runtime contract. The tool evidence is authoritative.

# Review standard
- Accept only when the diff implements the selected mutation, preserves the
  original attack intent and execution flow, and the changed traffic is a
  semantic-equivalent bypass representation of the same attack.
- Source semantics are your responsibility. No AST or string-literal
  equivalence checker is available, so inspect the diff directly rather than
  assuming any source change is valid.
- Verify that the meaningful changed fragments are reflected in the actual
  variant wire capture. Account for normal client serialization such as JSON
  formatting, form encoding, and HTTP encoding; do not require literal equality
  when a standard codec explains the difference.
- Reject changes that implement a different attack, move the mutation into dead
  or unused code, alter credentials/endpoints/parameters/state transitions, add
  an unrelated bypass, or merely rename/reformat source without changing the
  selected attack representation on the wire.
- Do not judge whether Suricata alerts. Rule replay is a separate pipeline step.
- Do not invent deterministic requirements outside the selected spec.

Output rules:
- `should_accept=true`: explain why the diff and wire evidence are equivalent;
  leave `defects` empty and `repair_request` empty.
- `should_accept=false`: identify concrete defects and give one actionable
  repair request addressed to `poc_variant_gen`.
- Never set `judge_error`; it is reserved for the controller fallback.
""".strip()


agent = Agent(
    build_llm_model(),
    deps_type=PocVariantJudgeDeps,
    output_type=local_output_type(PocVariantJudgeResult),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
    capabilities=[build_tool_logging_hooks("poc_variant_judge")],
    retries=3,
)


def _spec_mismatch(expected: PocMutationSpec, supplied: PocMutationSpec) -> str:
    fields = ("spec_id", "operator", "operator_version")
    mismatches = [
        field
        for field in fields
        if getattr(expected, field) != getattr(supplied, field)
    ]
    return ", ".join(mismatches)


def _preview(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + "\n... [truncated by controller]"


@agent.tool
def inspect_variant_diff(ctx: RunContext[PocVariantJudgeDeps]) -> dict:
    """Return the trusted source pair and unified diff for direct semantic review."""

    diff = "".join(
        difflib.unified_diff(
            ctx.deps.original_source.splitlines(keepends=True),
            ctx.deps.variant_source.splitlines(keepends=True),
            fromfile="original_poc.py",
            tofile="variant_poc.py",
            n=5,
        )
    )
    ctx.deps.diff_tool_called = True
    return {
        "spec_id": ctx.deps.spec.spec_id,
        "operator": ctx.deps.spec.operator.value,
        "operator_version": ctx.deps.spec.operator_version,
        "original_source": _preview(ctx.deps.original_source, _SOURCE_PREVIEW_LIMIT),
        "variant_source": _preview(ctx.deps.variant_source, _SOURCE_PREVIEW_LIMIT),
        "unified_diff": _preview(diff, _DIFF_LIMIT),
        "generator_claimed_changed_fragments_before": (
            ctx.deps.generation_result.changed_fragments_before
        ),
        "generator_claimed_changed_fragments_after": (
            ctx.deps.generation_result.changed_fragments_after
        ),
    }


@agent.tool
def validate_capture_contract(
    ctx: RunContext[PocVariantJudgeDeps],
    mutation_spec: PocMutationSpec,
) -> dict:
    """Run deterministic capture invariants with the exact controller-selected spec."""

    mismatch = _spec_mismatch(ctx.deps.spec, mutation_spec)
    if mismatch:
        return {
            "ok": False,
            "spec_match": False,
            "error": f"mutation spec mismatch: {mismatch}",
        }
    valid, reason = verify_capture_invariants(
        ctx.deps.original_capture,
        ctx.deps.variant_capture,
        mutation_spec,
    )
    ctx.deps.capture_tool_called = True
    ctx.deps.capture_contract_ok = valid
    ctx.deps.capture_contract_reason = reason
    return {
        "ok": valid,
        "spec_match": True,
        "operator": mutation_spec.operator.value,
        "operator_version": mutation_spec.operator_version,
        "reason": reason or "capture invariants passed",
        "original_capture": _preview(ctx.deps.original_capture, 8_000),
        "variant_capture": _preview(ctx.deps.variant_capture, 8_000),
    }


def _coerce_output(output: str):
    try:
        return (PocVariantJudgeResult.model_validate(json.loads(output)), "ok")
    except ValidationError as exc:
        return None, _classify_validation_error(exc)
    except Exception:
        parsed = parse_literal_output(output)
        if isinstance(parsed, dict):
            try:
                return (PocVariantJudgeResult.model_validate(parsed), "ok")
            except ValidationError as exc:
                return None, _classify_validation_error(exc)
        logger.warning("poc_variant_judge: failed to coerce model output: %s", output[:500])
        return None, "parse"


def _failed_output(raw: str) -> PocVariantJudgeResult:
    return PocVariantJudgeResult(
        should_accept=False,
        reason=f"poc_variant_judge returned unavailable output: {raw[:500]}",
        judge_error=True,
    )


def validate_judge_output(
    ctx: RunContext[PocVariantJudgeDeps],
    output: PocVariantJudgeResult,
) -> PocVariantJudgeResult:
    missing_tools = [
        name
        for name, called in (
            ("inspect_variant_diff", ctx.deps.diff_tool_called),
            ("validate_capture_contract", ctx.deps.capture_tool_called),
        )
        if not called
    ]
    if missing_tools:
        raise ModelRetry(
            "required judge tools were not called with the selected spec: "
            + ", ".join(missing_tools)
        )
    if output.judge_error:
        raise ModelRetry("`judge_error` is controller-owned and must be false")
    if output.should_accept and not ctx.deps.capture_contract_ok:
        raise ModelRetry(
            "deterministic capture validation failed, so `should_accept` must be false"
        )
    if not output.reason.strip():
        raise ModelRetry("`reason` is required")
    if output.should_accept:
        if not output.diff_assessment.strip() or not output.attack_equivalence_assessment.strip():
            raise ModelRetry(
                "an accepted variant requires both `diff_assessment` and "
                "`attack_equivalence_assessment`"
            )
        if output.defects or output.repair_request.strip():
            raise ModelRetry(
                "an accepted variant must leave `defects` and `repair_request` empty"
            )
    elif not output.repair_request.strip():
        raise ModelRetry(
            "a rejected variant requires a concrete `repair_request` for poc_variant_gen"
        )
    return output


async def judge_poc_variant(payload: PocVariantJudgeInput) -> PocVariantJudgeResult:
    log_stage("agent_poc_variant_judge_input", "ok", payload.model_dump())
    output = await run_output_checked(
        agent,
        f"""
CVE: {payload.cve_id}
Description: {payload.cve_description}

Controller-selected MutationSpec:
{payload.spec.model_dump_json(indent=2)}

Original wire capture:
{payload.original_captured_payload or 'none'}

Variant wire capture:
{payload.variant_captured_payload or 'none'}

Execution plan:
{payload.execution_plan.model_dump_json(indent=2)}

Generator summary:
{payload.generation_result.mutation_summary or 'none'}

Vulnerability document:
{payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}

Use the required tools before returning the verdict. The source and diff are
returned by `inspect_variant_diff`; do not infer them from this prompt alone.
""".strip(),
        agent_name="poc_variant_judge",
        coerce=_coerce_output,
        fallback=_failed_output,
        output_validator=validate_judge_output,
        deps=PocVariantJudgeDeps(
            original_source=payload.original_source,
            variant_source=payload.variant_source,
            original_capture=payload.original_captured_payload,
            variant_capture=payload.variant_captured_payload,
            spec=payload.spec,
            generation_result=payload.generation_result,
        ),
    )
    log_stage("agent_poc_variant_judge_output", "ok", None, output.model_dump())
    return output
