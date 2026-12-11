from __future__ import annotations
import json
import logging
import traceback

from typing import Any

from pydantic import BaseModel, ValidationError
from pydantic_ai import Agent
from pydantic_ai.models import ModelSettings
from pydantic_ai_skills import SkillsToolset

from app.agent_utils import (
    _classify_validation_error,
    local_output_type,
    parse_key_value_output,
    run_output_checked,
)
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import log_stage,build_tool_logging_hooks
from app.models import (
    PocExecutionPlan,
    SuricataRuleResult,
    VulnerabilityDocumentAnalysis,
    VulnerabilityIntel,
)
from app.paths import SKILLS_ROOT
from app.tools.rule_keywords import verify_suricata_keyword

logger = logging.getLogger("poc2rule")


def _coerce_rule_gen_output(output: str):
    try:
        return (SuricataRuleResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        loose = parse_key_value_output(output, {"rules"})
        if loose:
            try:
                return (SuricataRuleResult.model_validate(loose), "ok")
            except ValidationError as e:
                return (None, _classify_validation_error(e))
        logger.warning("rule_gen: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_rule_gen(raw: str) -> SuricataRuleResult:
    return SuricataRuleResult(
        rules=[],
        rule_rationale=f"unstructured output from model: {raw[:200]}",
        match_features=[],
    )

skills_toolset = SkillsToolset(
    directories=[str(SKILLS_ROOT / "rule-gen")],
    # Pure SKILL.md instructions only — no resources/scripts. Excluding
    # read_skill_resource/run_skill_script prevents an LLM guessing a resource
    # name from raising ModelRetry and hard-crashing via UnexpectedModelBehavior.
    exclude_tools=["read_skill_resource", "run_skill_script"],
)

class RuleGenPocContext(BaseModel):
    label: str
    path: str = ""
    source: str
    execution_plan: PocExecutionPlan


class RuleGenInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    pocs: list[RuleGenPocContext]
    compile_error: str = ""
    validation_feedback: str = ""
    judge_feedback: str = ""
    few_shot_examples: str = ""
    vulnerability_intel: VulnerabilityIntel | None = None
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None
    previous_rule_text: str = ""  # verbatim planner-compiled rule set to revise


PROMPT = f"""
	You are an expert Intrusion Detection System (IDS) engineer generating production-grade Suricata rules for HTTP-focused exploit detection.
	Analyze the provided PoC and CVE description to extract the core vulnerability signatures.

	# Strict Rule Writing Guidelines [CRITICAL]
	1. ANTI-OVERFITTING: DO NOT match on PoC-specific artifacts such as randomly generated filenames, hardcoded test URI prefixes (e.g., `/seclab-`, `/test-`), or tool-specific headers (e.g., `User-Agent: python-requests`). Distinguish the vulnerability mechanism from attacker-selected demonstration operands: commands such as `id` or `whoami` and conventional target files such as `/etc/passwd` are not signatures merely because they appear in the PoC. Match a specific operand only when the CVE requires that exact value; otherwise anchor the vulnerable sink, parameter, and exploit grammar.
	2. MULTI-STEP ATTACKS: If the PoC involves multiple HTTP requests (e.g., a login probe followed by a payload delivery), generate your rule to target the final, weaponized request.
	3. PRECISION BUFFERS:
			   - Request-header matches MUST use `http.request_header`.
			   - Response-header matches MUST use `http.response_header`.
			   - Do NOT use ambiguous `http.header` when `flow` selects one direction. Keep `http.header` only when the rule intentionally matches both request and response headers or the direction cannot be determined, and explain why in the rationale.
			   - NEVER hardcode spaces or colons in header matching.
			   - URI matches default to `http.uri`, which automatically URL-decodes and therefore matches equivalent encoded and unencoded attack bytes. Percent-encoding is normally a reason to use `http.uri`, not `http.uri.raw`. Use `http.uri.raw` only when URI normalization itself destroys the required syntax, most notably path traversal/dot-segment sequences such as `/../` that normalized matching collapses. Do not choose raw merely because the captured wire contains `%xx` bytes.
	   - For file uploads or RCE payloads, inspect `http.request_body` when the exploit signature lives there.
	   - Remember to escape semicolons, quotes and backslashes within rule options (e.g., content, pcre, msg) while writing suricata rules.
	4. CONTENT ESCAPING: Never use `;` literally inside a `content:"..."` value — Suricata treats `;` as the option terminator even inside quotes and will break parsing. When the attack payload contains `;`, encode it as hex using pipe notation: `content:"|3b|"` for `;`. For example, instead of `content:"&#x62;"`, write `content:"|26 23 78 36 32|"` (or match the decoded form of the bytes if the protocol semantics allow it).
	5. EVASION RESISTANCE & ROBUST MATCHING: Do not rely on overly strict exact strings for attack payloads. Prefer literal anchors that are stable under the declared semantic-equivalent mutation. `distance` and `within` are narrowing order/window constraints, not generic flexibility modifiers. Use them only when ordering is part of the exploit grammar, never merely because a negative PoC differs in parameter order, JSON key order, whitespace, or an equivalent encoding representation. Use `pcre` only when necessary.
	6. FEEDBACK LOOP: When `validation_feedback` is provided, first classify it — the fix differs by failure type:
	   - `[POSITIVE_MISS]`: a POSITIVE PoC did NOT alert. The rule is too STRICT (under-matching). Use rule 8's generalization diagnosis to identify the blocking constraint.
	   - `[SEMANTIC_VARIANT_MISS]`: an accepted equivalent case/encoding/order/whitespace variant did not alert. The controller supplies the mutation feedback and trusted source diff. Infer the changed wire semantics from that diff and preserve the same attack mechanism. Do not guess a different encoding family.
	   - `[NEGATIVE_FALSE_POSITIVE]`: a NEGATIVE PoC DID alert. The rule is too BROAD (over-matching). The controller supplies the negative feedback and trusted source diff. Narrow the exact structural condition that separates it from the positive PoC. Do not infer that parameter order, JSON key order, or whitespace is semantic unless the supplied evidence shows the vulnerability itself depends on it.
	   - Never use `distance`/`within` merely to satisfy a negative if the supplied evidence shows the same attack remains valid after parameter or JSON key reordering.
	7. PRE-VALIDATION FEEDBACK: When `compile_error` contains `[UNKNOWN_KEYWORD]` or `[BAD_CONTENT_CHARS]`, the error message tells you exactly which keyword is broken and what to do. Fix the keyword per the suggestion (e.g. `[UNKNOWN_KEYWORD] 'http.url' is not a recognized Suricata keyword` -> use `http.uri` or `http.uri.raw`), then re-check your entire rule for other issues before re-submitting.
	8. MISSED-POSITIVE GENERALIZATION (ONLY for `[POSITIVE_MISS]`; never for `[NEGATIVE_FALSE_POSITIVE]`): When the validation feedback reports a positive PoC was missed, the planner has ALREADY run a deterministic generalization replay and appended its findings to the feedback (`diagnosis:` and `minimal_firing_rule:`). Do NOT call any generalization tool — it is not available to you. Read the `diagnosis:` field first: it lists, per match group, the exact buffer / keyword / modifier change that unblocks firing (e.g. `group 3 (content:"$B1337"): buffer http.request_body -> pkt_data`). Use `minimal_firing_rule:` as the "least change that fires" reference: rewrite YOUR rule by applying only those changes (drop its temporary `sid:`/`msg:"...#g..."`). Do NOT emit the minimal rule verbatim, and do NOT relax it further than the diagnosis requires.
		9. STICKY-BUFFER DIAGNOSIS: If the `diagnosis:` in the feedback relocates a buffer for a group (e.g. `buffer http.request_body -> pkt_data`), the `content`/`pcre` was matched against the wrong buffer — relocate it per the diagnosis (e.g. `http.uri` is normalized and swallows `/../`, so switch to `http.uri.raw`; a body-bound signature that never fires may need `pkt_data`). If the new buffer is unfamiliar, call `verify_suricata_keyword` on it EXACTLY ONCE per buffer — the tool is deterministic, so re-querying the same keyword returns the same docs and adds no information. Read the returned usage, rewrite immediately; do NOT re-verify the same keyword or query sibling buffers in a loop.
		10. FEW-SHOT REFERENCES: Similar CVE-rule pairs may be provided as references. Use them for abstraction level and style only. Do not copy irrelevant artifacts from them.
			11. RULE-WRITING BASELINE: For protocol, sticky-buffer, raw/normalized buffer, flow-direction, stateful, domain, or pcre-performance choices, consult `rule-writing-baseline` once before drafting or making a major rewrite. The CVE description, prepared PoC source, controller-provided source diffs/feedback, and the current compiled rule set override generic guidance. Do not treat scaffold/mock response codes or bodies as exploit evidence.
		12. CVE-DESCRIPTION AUTHORITY AND SPECULATIVE-RULE BAN: Every emitted
		    rule must map to a mechanism described by the CVE and evidenced in the
		    prepared PoC. Do not preserve speculative request variants that the PoC
		    refinement stage invented but the CVE does not support. Generic syntax
		    such as `{{...}}`, `__proto__`, malformed JSON, or an arbitrary binary
		    fragment is not sufficient as the sole attack predicate unless that
		    syntax itself is the CVE mechanism.
	# Self-Check Before Returning (no tool call needed)
	Before returning your final rules, mentally walk through each rule:
	- Every sticky buffer (`http.uri`, `http.request_header`, `http.response_header`, etc.) must appear BEFORE the content/pcre it constrains.
	- Every unidirectional HTTP rule uses the matching directional header buffer: `to_server` -> `http.request_header`, `to_client` -> `http.response_header`.
	- Every `content:"..."` value must NOT contain a literal `;` (use hex `|3b|`).
	- No unknown keywords like `http.url` — only documented Suricata sticky buffers and standard keywords.
	- Each TCP/HTTP rule has `flow:established,to_server;`; each UDP rule has
	  `flow:stateless;` right after the IP/port header.
	- A rule does not rely on one generic syntax token as its only discriminator.
	- Every rule can be justified by the CVE description, prepared PoC source,
	  and any controller-provided failure diff; delete speculative rules that
	  cannot meet those conditions.
	If a `compile_error` persists with syntax/modifier-order issues (not unknown keywords), consult the `compile-error-fix` skill; otherwise do not rely on it.

	# Output Requirements
	- Return Suricata rules in `rules`.
	- SID ASSIGNMENT: Emit rules with sequential sids starting from 2023000 (2023000, 2023001, 2023002, ... in emission order). The planner reassigns sids deterministically anyway, but a predictable order lets the planner map validation results back to individual rules.
	- EVERY rule MUST include protocol-appropriate flow semantics: use
	  `flow:established,to_server;` for HTTP/TCP and `flow:stateless;` for UDP.
	  Place it immediately after the IP/port header. A single UDP datagram must
	  be detectable without an established bidirectional session.
	- Generate mechanism-oriented rules from PoC evidence. When validation feedback introduces an accepted semantic variant, revise the relevant rule so it covers that variant without losing the original trigger.
	- Do NOT aggressively merge different PoC variants into one rule. Leave cross-PoC consolidation, redundancy judgment, and merge decisions to the rule_judge agent.
	- If two PoCs are clearly identical in the vulnerability-triggering request, they may share one rule; otherwise prefer separate rules over an over-broad merged rule.
	- Each rule must still avoid PoC-only artifacts and focus on vulnerability semantics.
	""".strip()



agent = Agent(
    build_llm_model(),
    output_type=local_output_type(SuricataRuleResult),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.2, timeout=settings.llm_timeout),
    tools=[verify_suricata_keyword],
    toolsets= [skills_toolset],
    capabilities=[build_tool_logging_hooks("rule_gen")],
    retries=3
)


def build_rule_gen_poc_context(poc: RuleGenPocContext) -> dict[str, Any]:
    return {
        "execution_plan": poc.execution_plan.model_dump(
            mode="json",
            include=("victim_mode", "example_command", "notes")
        ),
        "source": poc.source,
    }


async def generate_rule(payload: RuleGenInput) -> SuricataRuleResult:
    poc_context = [build_rule_gen_poc_context(poc) for poc in payload.pocs]
    log_stage(
        "agent_rule_gen_input",
        "ok",
        {
            "cve_id": payload.cve_id,
            "poc_count": len(payload.pocs),
            "compile_error": payload.compile_error,
            "validation_feedback": payload.validation_feedback,
            "judge_feedback": payload.judge_feedback,
        },
        poc_context,
    )
    output = await run_output_checked(
        agent,
        f"""
        CVE: {payload.cve_id}
        {payload.cve_description}

        Compile error: {payload.compile_error or 'none'}
        Validation feedback: {payload.validation_feedback or 'none'}
        Judge feedback: {payload.judge_feedback or 'none'}
        Vulnerability intelligence: {payload.vulnerability_intel.model_dump_json(indent=2) if payload.vulnerability_intel else 'none'}
        Structured vulnerability document: {payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}
        Few-shot references: {payload.few_shot_examples or 'none'}
        Current planner-compiled rule set to revise (verbatim):
        {payload.previous_rule_text or 'none'}

        Prepared PoCs:
        {poc_context}
        """.strip(),
        agent_name="rule_gen",
        coerce=_coerce_rule_gen_output,
        fallback=_failed_rule_gen,
    )
    log_stage("agent_rule_gen_output", "ok", None, output)
    return output
