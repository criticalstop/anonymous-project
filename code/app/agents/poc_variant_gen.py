from __future__ import annotations

import json
import logging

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
from app.logging_utils import log_stage
from app.models import (
    CandidateGenerationStatus,
    PocExecutionPlan,
    PocVariantGenerationResult,
    VulnerabilityDocumentAnalysis,
)
from app.paths import SKILLS_ROOT
from app.tools.guarded_skills import GuardedSkillsToolset
from app.tools.poc_mutation import POC_MUTATION_OPERATOR_BY_SKILL

logger = logging.getLogger("poc2rule")


class PocVariantGenDeps(BaseModel):
    blocked_skill_names: frozenset[str] = Field(default_factory=frozenset)
    loaded_skill_names: set[str] = Field(default_factory=set)


positive_variant_skills = GuardedSkillsToolset(
    directories=[str(SKILLS_ROOT / "poc-variant-gen")],
    exclude_tools=["read_skill_resource", "run_skill_script"],
    max_skills_per_run=1,
)


class PocVariantGenInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    original_poc_source: str
    captured_payload: str = ""
    execution_plan: PocExecutionPlan
    repair_feedback: str = ""
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None


PROMPT = """
You are a security test-data engineer creating at most one semantic-equivalent
positive variant from an existing, working Python Proof of Concept.

# Selection procedure
1. Call `list_skills` once. Its response is the complete set exposed for this
   run and may intentionally exclude transformations already accepted or
   exhausted by the controller.
2. Choose exactly ONE skill whose description and applicability conditions fit
   the original PoC and captured traffic. Select the single highest-value
   transformation for testing parser/detection robustness, not merely the first
   skill that appears applicable. Accepted types are omitted from later rounds,
   so choose the most valuable remaining type each round.
3. Call `load_skill` for that exact skill and follow it. Do not inspect or guess
   skills omitted from the current list.
4. Return `status=no_applicable_candidate` with a concrete reason when no
   exposed skill applies. Otherwise return `status=candidate` with exactly one
   complete modified source and the selected skill name.

# Non-negotiable contract
1. Return the COMPLETE modified Python source in `variant_source`.
2. Apply ONLY the single transformation described by the selected skill.
3. Preserve request count, request order, methods, routes, authentication
   flow, target host, payload parameter names, and every non-mutated value.
4. Do not invent another bypass, payload, endpoint, exploit step, retry, or
   fallback. Do not merge two operators unless the selected operator explicitly
   names a combined mutation.
5. The transformed traffic must remain semantically equivalent for the target
   parser. This variant tests detection robustness, not a second vulnerability.
6. Do not change imports, control flow, command-line behavior, or network target.
   Prefer changing only the literal request/body/payload bytes named by the
   loaded skill.

Output fields:
- `status`: `candidate` or `no_applicable_candidate`.
- `reason`: concise applicability or failure explanation.
- `selected_skill`: exact current-list skill name for a candidate; empty for a
  no-applicable result.
- `variant_source`: complete final Python source, never a diff or fragment.
- `mutation_summary`: exact description of the bytes/literals changed.
- `changed_fragments_before` / `changed_fragments_after`: corresponding literal
  fragments before and after the mutation.

The controller compiles and executes the source, then an independent judge
reviews its source diff and actual wire capture. Syntax errors, request-plan
changes, or a non-equivalent transformation will be rejected and sent back for
repair.
""".strip()


agent = Agent(
    build_llm_model(),
    deps_type=PocVariantGenDeps,
    output_type=local_output_type(PocVariantGenerationResult),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
    toolsets=[positive_variant_skills],
    retries=3,
)


def _coerce_output(output: str):
    try:
        return (PocVariantGenerationResult.model_validate(json.loads(output)), "ok")
    except ValidationError as exc:
        return None, _classify_validation_error(exc)
    except Exception:
        parsed = parse_literal_output(output)
        if isinstance(parsed, dict):
            try:
                return (PocVariantGenerationResult.model_validate(parsed), "ok")
            except ValidationError as exc:
                return None, _classify_validation_error(exc)
        logger.warning("poc_variant_gen: failed to coerce model output: %s", output[:500])
        return None, "parse"


def _failed_output(raw: str) -> PocVariantGenerationResult:
    return PocVariantGenerationResult(
        status=CandidateGenerationStatus.candidate,
        reason=f"poc_variant_gen returned invalid output: {raw[:500]}",
    )


def validate_variant_output(
    ctx: RunContext[PocVariantGenDeps],
    output: PocVariantGenerationResult,
) -> PocVariantGenerationResult:
    if output.status == CandidateGenerationStatus.no_applicable_candidate:
        if not output.reason.strip():
            raise ModelRetry(
                "`no_applicable_candidate` requires a concrete reason explaining "
                "why none of the currently visible skills applies."
            )
        if output.variant_source.strip() or output.selected_skill.strip():
            raise ModelRetry(
                "a no-applicable result must leave `selected_skill` and "
                "`variant_source` empty"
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
    if output.selected_skill not in POC_MUTATION_OPERATOR_BY_SKILL:
        raise ModelRetry(
            "`selected_skill` does not map to a supported mutation contract"
        )
    source = output.variant_source
    if not source.strip():
        raise ModelRetry("`variant_source` is empty. Return the complete Python source.")
    try:
        compile(source, "<poc_variant>", "exec")
    except SyntaxError as exc:
        raise ModelRetry(
            f"`variant_source` has a syntax error at line {exc.lineno}: {exc.msg}. "
            "Return the complete corrected source."
        ) from exc
    return output


async def generate_poc_variant(
    payload: PocVariantGenInput,
    *,
    blocked_skill_names: frozenset[str] | set[str] = frozenset(),
) -> PocVariantGenerationResult:
    deps = PocVariantGenDeps(
        blocked_skill_names=frozenset(blocked_skill_names),
    )
    log_stage(
        "agent_poc_variant_gen_input",
        "ok",
        {**payload.model_dump(), "blocked_skill_count": len(deps.blocked_skill_names)},
    )
    prompt = f"""
CVE: {payload.cve_id}
Description: {payload.cve_description}

Execution plan:
{payload.execution_plan.model_dump_json(indent=2)}

Captured original traffic:
{payload.captured_payload or 'none'}

Previous repair feedback:
{payload.repair_feedback or 'none'}

Vulnerability document:
{payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}

Complete original PoC source:
{payload.original_poc_source}
""".strip()
    output = await run_output_checked(
        agent,
        prompt,
        agent_name="poc_variant_gen",
        coerce=_coerce_output,
        fallback=_failed_output,
        deps=deps,
        output_validator=validate_variant_output,
    )
    log_stage("agent_poc_variant_gen_output", "ok", None, output.model_dump())
    return output
