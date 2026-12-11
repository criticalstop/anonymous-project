from __future__ import annotations
import json
import logging
import traceback
from pydantic import BaseModel, ValidationError
from pydantic_ai import Agent
from pydantic_ai.models import ModelSettings

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import log_stage
from app.models import (
    CVESummary,
    PocExecutionPlan,
    RuleValidationCaseResult,
    SuricataRuleJudgeResult,
    VulnerabilityDocumentAnalysis,
)


RULE_JUDGE_THRESHOLD = 0.75

logger = logging.getLogger("poc2rule")


def _passes_rule_judge(result: SuricataRuleJudgeResult) -> bool:
    return result.overall_score >= RULE_JUDGE_THRESHOLD


def _coerce_rule_judge_output(output: str):
    try:
        return (SuricataRuleJudgeResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("rule_judge: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_rule_judge(raw: str) -> SuricataRuleJudgeResult:
    return SuricataRuleJudgeResult(
        overall_score=0.0,
        generalization_score=0.0,
        false_positive_score=0.0,
        performance_score=0.0,
        passes_threshold=False,
        defects=["agent returned unstructured output"],
        feedback=f"unstructured output from model: {raw[:200]}",
    )


class RuleJudgePocContext(BaseModel):
    label: str
    path: str = ""
    execution_plan: PocExecutionPlan
    positive_captured_payload: str = ""
    negative_captured_payload: str = ""
    source_excerpt: str = ""
    negative_source_excerpt: str = ""


class RuleJudgeInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    pocs: list[RuleJudgePocContext]
    rules: list[str]
    compile_error: str = ""
    validation_results: list[RuleValidationCaseResult]
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None


SCORE_SURICATA_PROMPT = """
You are an expert Suricata Rule Evaluator (LLM-as-a-Judge) in an automated detection engineering pipeline.

Your task is to critically evaluate a generated Suricata rule set against the provided CVE, all PoC variants, and sandbox feedback.

The rule_gen agent generates mechanism-oriented rules from PoC evidence and does not aggressively merge rules. Your job includes judging whether rules should be kept separate, merged, or revised.

Evaluate the rule SET, not an isolated single rule. The set may contain one rule or multiple rules.

Rate the rule set on a scale of 0.0 to 1.0 across these criteria:

1) Coverage across PoC variants (0-1)
  - 1.0: The rule set has a plausible detection path for every provided PoC variant and each rule contributes to covering a real trigger family.
  - 0.0: One or more PoC variants are clearly uncovered, or the rule set only detects incidental traffic.

2) Generalization & Anti-Overfitting (0-1)
  - 1.0: Rules extract core vulnerability triggers shared by a trigger family.
  - 0.0: Rules hardcode PoC artifacts such as random paths, generated filenames,
    attacker-selected demonstration operands (for example `/etc/passwd` or `id`),
    or tool-specific headers.

3) False Positive Control & Specificity (0-1)
  - 1.0: The rule set is specific enough for the vulnerability context and does not rely on dangerously broad alert conditions.
  - 0.0: Rules match generic HTTP behavior, generic SQL keywords, or other normal traffic without enough exploit context.

4) Rule-set design, consolidation & redundancy (0-1)
  - 1.0: Rules that cover genuinely distinct trigger families are kept separate, while obviously mergeable/duplicative rules are identified in feedback.
  - 0.0: Rules are duplicative, contradictory, unnecessarily split one invariant trigger, or should clearly be consolidated but are not flagged.

5) Engine Performance & Safety (0-1)
  - 1.0: Clean Suricata syntax, bounded matching, and performant PCRE usage.
  - 0.0: Contains ReDoS-prone PCREs, excessive broad matching, or unsafe/invalid Suricata constructs.

Sandbox validation currently reports whether each PoC produced any new Suricata alert event. Use that feedback, but still inspect whether the rule set is semantically appropriate and not merely triggering on unrelated/noisy alerts.

Return structured scores and concise feedback describing rule-set defects. If rules should be merged, specify exactly which rule indexes should be consolidated and why. 
If separate rules are justified, state the trigger families they cover. The feedback must help a rule-generation agent revise the rules.
""".strip()


agent = Agent(
  build_llm_model(),
  output_type=local_output_type(SuricataRuleJudgeResult),
  system_prompt=SCORE_SURICATA_PROMPT,
  model_settings=ModelSettings(temperature=0.1, timeout=settings.llm_timeout),
  retries=3
)


async def judge_rule(payload: RuleJudgeInput) -> SuricataRuleJudgeResult:
    log_stage("agent_rule_judge_input", "ok", payload.model_dump())
    validation_cases_by_label: dict[str, list[dict]] = {}
    for case in payload.validation_results:
        validation_cases_by_label.setdefault(case.label, []).append(case.model_dump())
    poc_context = []
    for poc in payload.pocs:
        poc_context.append({
            "label": poc.label,
            "path": poc.path,
            "execution_plan": poc.execution_plan.model_dump(mode="json"),
            "positive_captured_payload": poc.positive_captured_payload,
            "negative_captured_payload": poc.negative_captured_payload,
            "validation_cases": validation_cases_by_label.get(poc.label, []),
            "source_excerpt": poc.source_excerpt,
            "negative_source_excerpt": poc.negative_source_excerpt,
        })
    rules_context = [{"index": index + 1, "rule": rule} for index, rule in enumerate(payload.rules)]
    judged = await run_output_checked(
        agent,
        f"""
        CVE: {payload.cve_id}
        {payload.cve_description}

        Compile error: {payload.compile_error or 'none'}
        Structured vulnerability document: {payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}
        Rule count: {len(payload.rules)}
        Generated rules: {rules_context}
        Prepared PoCs with validation results: {poc_context}

        Evaluate whether this mechanism-oriented rule set appropriately covers all positive PoC variants while avoiding alerts on their negative PoCs. Penalize any rule set that alerts on negative PoCs even if all positives alert. Decide whether each rule maps to a distinct trigger family, is redundant/overfit, should be tightened to avoid negative traffic, or should be merged with another rule. If merging is appropriate, identify the rule indexes to merge and the invariant condition a merged rule should use.
        """.strip(),
        agent_name="rule_judge",
        coerce=_coerce_rule_judge_output,
        fallback=_failed_rule_judge,
    )
    judged.passes_threshold = _passes_rule_judge(judged)
    log_stage("agent_rule_judge_output", "ok", None, judged.model_dump())
    return judged
