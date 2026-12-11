from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, List
from app.agents.mock_build_agent import build_mock_environment
from app.agents.negative_poc_gen import (
    NEGATIVE_POC_STRATEGY_BY_SKILL,
    NegativePocGenInput,
    generate_negative_poc,
)
from app.agents.negative_poc_judge import NegativePocJudgeInput, judge_negative_poc
from app.agents.poc_generator import PocGeneratorInput, generate_poc
from app.agents.poc_judge import PocJudgeInput, judge_poc
from app.agents.poc_refine import PocRefineInput, refine_poc
from app.agents.poc_variant_gen import PocVariantGenInput, generate_poc_variant
from app.agents.poc_variant_judge import (
    PocVariantJudgeInput,
    judge_poc_variant,
)
from app.agents.rule_gen import RuleGenInput, RuleGenPocContext, generate_rule
from app.agents.rule_judge import RuleJudgeInput, RuleJudgePocContext, judge_rule
from app.agents.vuln_doc_parser import (
    VulnDocParserInput,
    parse_vulnerability_document,
)
from app.config import ROOT_DIR, settings
from app.exceptions import InfrastructureUnavailable, JobCancelled, PocUnsupported
from app.logging_utils import log_stage
from app.paths import resolve_cvelist_paths
from app.models import (
    CandidateGenerationStatus,
    CVESummary,
    ExploitCandidate,
    PocExecutionPlan,
    PocMutationSpec,
    PocFailureOwner,
    PocVictimMode,
    PocVariantFailureOwner,
    PocVariantObservation,
    PreparedPoc,
    PocJudgeResult,
    SemanticVariantCaseResult,
    SemanticVariantReplaySession,
    MockEnvInput,
    MockEnvResult,
    NegativePocCandidateObservation,
    NegativePocGenerationResult,
    NegativePocJudgeResult,
    RuleValidationCaseResult,
    RuleValidationSnapshot,
    ValidationResult,
    VictimCaptureResult,
    WorkflowState,
)
from app.rag.chroma_suricata import query_similar_cve_rule_pairs
from app.runtime_context import get_runtime_context
from app.runtime_manager import restore_job_victim
from app.tools.docker_runner import *
from app.tools.negative_poc_gate import (
    merge_passed,
    negative_gate_satisfied,
    resolve_failed_negatives,
)
from app.tools.poc_mutation import (
    POC_MUTATION_OPERATOR_BY_SKILL,
    mutation_spec_from_skill,
    verify_capture_invariants,
)
from app.tools.cve_search import CVEParser
from app.tools.exploitdb import build_exploit_metadata, read_poc_file, search_exploitdb
from app.tools.rule_generalize_runner import generalize_rule_for_positive_poc
from app.tools.suricata_compiler import (
    compile_suricata_rule,
    get_environment_fingerprint,
    reload_rules,
    restart_suricata_container,
)
from app.tools.rule_normalizer import prevalidate_batch
from app.workflow_status import workflow_failure_reason, workflow_succeeded


# Deterministic per-rule sid base for validation-time attribution. Distinct from
# the generalization replay's BASE_SID=9_000_000 so replay windows never collide.
RULE_SID_BASE = 1_000_000
_SID_RE = re.compile(r"sid\s*:\s*\d+\s*;")
_CVE_REFERENCE_RE = re.compile(
    r"reference\s*:\s*cve\s*,\s*(?:CVE-)?(\d{4}-\d+)\s*;",
    re.IGNORECASE,
)
_INFRASTRUCTURE_FAILURES = {
    "docker_missing",
    "attacker_unavailable",
    "victim_unavailable",
}
_RULE_FEEDBACK_DIFF_LIMIT = 5_000
_RULE_FEEDBACK_DIFF_LINE_LIMIT = 1_200
_RULE_FEEDBACK_CONTEXT_CHARS = 240
_RULE_FEEDBACK_TOTAL_DIFF_LIMIT = 16_000


def _check_cancel(cancel_check) -> None:
    if cancel_check is not None and cancel_check():
        raise JobCancelled("job cancellation requested")


def _capture_port_for_plan(
    execution_plan: PocExecutionPlan,
    default_port: int,
) -> int:
    if execution_plan.victim_mode == PocVictimMode.scaffold:
        return execution_plan.suggested_service_port or default_port
    return default_port


def _raise_for_infrastructure_failure(result: ValidationResult) -> None:
    if result.failure_reason not in _INFRASTRUCTURE_FAILURES:
        return
    message = result.stderr or result.failure_reason
    log_stage(
        "infrastructure_error",
        "error",
        {"failure_reason": result.failure_reason},
        error=message,
    )
    raise InfrastructureUnavailable(message, stage=result.failure_reason)


def _rewrite_sid_outside_quotes(rule: str, sid: int) -> str:
    """Replace the first option-level `sid:N;` (outside double quotes) with sid.

    Quote-tracking matters: a rule may legitimately carry `content:"sid:123;"`
    and a naive regex would corrupt that content value. Falls back to appending
    the sid when no option-level sid exists.
    """
    out: list[str] = []
    in_quote = False
    i = 0
    replaced = False
    while i < len(rule):
        ch = rule[i]
        if ch == '"':
            in_quote = not in_quote
            out.append(ch)
            i += 1
            continue
        if not in_quote:
            m = _SID_RE.match(rule, i)
            if m:
                out.append(f"sid:{sid};")
                i = m.end()
                replaced = True
                continue
        out.append(ch)
        i += 1
    if not replaced:
        trimmed = rule.rstrip()
        if trimmed.endswith(")"):
            trimmed = trimmed[:-1].rstrip().rstrip(";") + f"; sid:{sid};)"
        else:
            trimmed = trimmed.rstrip(";") + f"; sid:{sid};"
        return trimmed
    return "".join(out)


def _bind_rule_cve_reference(rule: str, cve_id: str) -> str:
    existing = {
        f"CVE-{value.upper()}"
        for value in _CVE_REFERENCE_RE.findall(rule)
    }
    if cve_id.upper() in existing:
        return rule
    canonical = f"reference:cve,{cve_id.upper()};"
    trimmed = rule.rstrip()
    if trimmed.endswith(")"):
        return f"{trimmed[:-1].rstrip()} {canonical})"
    return f"{trimmed.rstrip(';')}; {canonical})"


def _assign_rule_sids(rules: list[str]) -> list[str]:
    """Force the i-th non-empty rule's sid to RULE_SID_BASE + i.

    The LLM may emit arbitrary/missing/duplicate sids; rewriting them here gives
    every rule a unique, predictable sid so per-rule alert attribution works in
    validate_rule_set_from_attacker (which reports ValidationResult.alert_sids).
    """
    out: list[str] = []
    for rule in rules:
        if not rule.strip():
            continue
        out.append(_rewrite_sid_outside_quotes(rule, RULE_SID_BASE + len(out)))
    return out


def _commit_final_rules(state: WorkflowState, rules: list[str]) -> str:
    """Persist the exact compiler/validator rule text on the workflow state."""
    if state.suricata_rule is None:
        raise RuntimeError("cannot commit final rules without a rule generation result")
    state.suricata_rule.rules = list(rules)
    return "\n".join(rules)


def _select_surviving_rules(
    rules_with_sids: list[str],
    per_poc_alert_sids: dict[str, list[int]],
    per_neg_alert_sids: dict[str, list[int]],
) -> tuple[list[str], dict[int, str]]:
    """Keep only rules that proved useful: fired on >=1 positive PoC AND never
    on any negative PoC. Returns (surviving_rule_texts, {sid: elimination_reason}).

    Rules eliminated:
      - fired on a negative PoC (false positive liability), or
      - never fired on any positive PoC (no detection value).
    """
    fired_positive: set[int] = set()
    for sids in per_poc_alert_sids.values():
        fired_positive.update(sids)
    fired_negative: set[int] = set()
    for sids in per_neg_alert_sids.values():
        fired_negative.update(sids)

    surviving: list[str] = []
    eliminated: dict[int, str] = {}
    for rule in rules_with_sids:
        m = _SID_RE.search(rule)
        if not m:
            continue  # no parseable sid: cannot attribute, drop defensively
        sid = int(m.group(0).split(":")[1].rstrip(";").strip())
        if sid in fired_negative:
            eliminated[sid] = "fired on negative PoC (false positive)"
        elif sid not in fired_positive:
            eliminated[sid] = "never fired on any positive PoC"
        else:
            surviving.append(rule)
    return surviving, eliminated


def _read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8", errors="ignore") if path else ""


def _write_text(path: str, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)    #一般不会执行
    target.write_text(content, encoding="utf-8")

def _append_command_usage(path: str, command: str):
    if not command:
        return
    target = Path(path)
    with open(target,"r") as fp:
        poc_source = fp.readlines()
    poc_source.insert(0,"#poc2rule-usage:"+command+"\n")
    with open(target,"w") as fp:
        fp.writelines(poc_source)

def _prepared_positive_source(prepared_poc: PreparedPoc) -> str:
    return _read_text(prepared_poc.runtime_path)


def _prepared_negative_source(prepared_poc: PreparedPoc) -> str:
    if prepared_poc.negative_candidates:
        return _read_text(prepared_poc.negative_candidates[0].negative_poc_path)
    return ""


def _poc_file_name(label: str) -> str:
    return f"{label}.py" if not label.endswith(".py") else label


def _runtime_poc_path(label: str) -> str:
    return str(get_runtime_context().poc_dir / _poc_file_name(label))


def _negative_runtime_candidate_path(label: str, index: int) -> str:
    return str(get_runtime_context().poc_dir / f"{label}_neg_{index}.py")


def _semantic_variant_runtime_path(label: str, spec: PocMutationSpec) -> str:
    safe_spec_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", spec.spec_id).strip("_")
    return str(
        get_runtime_context().poc_dir
        / f"{label}_variant_{safe_spec_id or spec.operator.value}.py"
    )


def _case_result(label: str, kind: str, result: ValidationResult, success: bool, note: str = "") -> RuleValidationCaseResult:
    return RuleValidationCaseResult(
        label=label,
        kind=kind,
        success=success,
        poc_executed=result.poc_executed,
        alert_detected=result.alert_detected,
        expected_cve_id=result.expected_cve_id,
        own_alert_sids=result.own_alert_sids,
        cross_alert_sids=result.cross_alert_sids,
        matched_rule_cves=result.matched_rule_cves,
        alert_wait_seconds=result.alert_wait_seconds,
        failure_reason=result.failure_reason,
        alert_log_excerpt=result.alert_log_excerpt,
        note=note,
    )


def _preview_text(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    head = (limit * 2) // 3
    tail = limit - head
    return (
        value[:head]
        + f"\n... [{len(value) - limit} characters omitted] ...\n"
        + value[-tail:]
    )


def _compact_changed_line_pair(removed: str, added: str) -> tuple[str, str]:
    """Keep the changed span and nearby context from a very long source line."""

    old = removed[1:].rstrip("\n")
    new = added[1:].rstrip("\n")
    prefix_len = 0
    limit = min(len(old), len(new))
    while prefix_len < limit and old[prefix_len] == new[prefix_len]:
        prefix_len += 1

    suffix_len = 0
    while (
        suffix_len < limit - prefix_len
        and old[-1 - suffix_len] == new[-1 - suffix_len]
    ):
        suffix_len += 1

    old_end = len(old) - suffix_len
    new_end = len(new) - suffix_len
    before = max(0, prefix_len - _RULE_FEEDBACK_CONTEXT_CHARS)
    old_after = min(len(old), old_end + _RULE_FEEDBACK_CONTEXT_CHARS)
    new_after = min(len(new), new_end + _RULE_FEEDBACK_CONTEXT_CHARS)

    def render(line: str, start: int, end: int) -> str:
        focus = line[start:end]
        if len(focus) > _RULE_FEEDBACK_DIFF_LINE_LIMIT:
            focus = _preview_text(focus, _RULE_FEEDBACK_DIFF_LINE_LIMIT)
        return focus

    old_focus = render(old, before, old_after)
    new_focus = render(new, before, new_after)
    prefix_marker = "... " if before else ""
    old_suffix_marker = " ..." if old_after < len(old) else ""
    new_suffix_marker = " ..." if new_after < len(new) else ""
    return (
        f"-{prefix_marker}{old_focus}{old_suffix_marker}\n",
        f"+{prefix_marker}{new_focus}{new_suffix_marker}\n",
    )


def _bounded_source_diff(
    original_source: str,
    changed_source: str,
    *,
    fromfile: str,
    tofile: str,
) -> str:
    diff_lines = list(
        difflib.unified_diff(
            original_source.splitlines(keepends=True),
            changed_source.splitlines(keepends=True),
            fromfile=fromfile,
            tofile=tofile,
            n=3,
        )
    )
    compacted: list[str] = []
    index = 0
    while index < len(diff_lines):
        current = diff_lines[index]
        if (
            current.startswith("-")
            and not current.startswith("---")
            and index + 1 < len(diff_lines)
            and diff_lines[index + 1].startswith("+")
            and not diff_lines[index + 1].startswith("+++")
            and len(current) + len(diff_lines[index + 1])
            > _RULE_FEEDBACK_DIFF_LINE_LIMIT * 2
        ):
            removed, added = _compact_changed_line_pair(
                current,
                diff_lines[index + 1],
            )
            compacted.extend((removed, added))
            index += 2
            continue
        compacted.append(
            current
            if len(current) <= _RULE_FEEDBACK_DIFF_LINE_LIMIT
            else _preview_text(current, _RULE_FEEDBACK_DIFF_LINE_LIMIT) + "\n"
        )
        index += 1
    return _preview_text("".join(compacted), _RULE_FEEDBACK_DIFF_LIMIT)


def _source_diff_from_positive(
    prepared_poc: PreparedPoc,
    changed_source_path: str,
    *,
    changed_role: str,
) -> str:
    if not changed_source_path:
        return ""
    try:
        changed_source = _read_text(changed_source_path)
    except OSError:
        return ""
    return _bounded_source_diff(
        _prepared_positive_source(prepared_poc),
        changed_source,
        fromfile="positive_poc.py",
        tofile=f"{changed_role}.py",
    )


def _variant_feedback_note(observation: PocVariantObservation) -> str:
    generation = observation.generation_result
    details = [observation.spec.description.strip()]
    if generation is not None:
        details.extend(
            value.strip()
            for value in (
                generation.mutation_summary,
                (
                    "changed source fragments: "
                    + ", ".join(generation.changed_fragments_before)
                    + " -> "
                    + ", ".join(generation.changed_fragments_after)
                    if generation.changed_fragments_before
                    or generation.changed_fragments_after
                    else ""
                ),
            )
            if value.strip()
        )
    return "\n".join(details)


async def _build_negative_candidate(
    label: str,
    execution_plan,
    execution_command: str,
    generation: NegativePocGenerationResult,
    victim_port: int,
    *,
    candidate_index: int,
) -> list[NegativePocCandidateObservation]:
    if (
        generation.status == CandidateGenerationStatus.no_applicable_candidate
        or not generation.candidate_source.strip()
    ):
        return []

    candidate_path = _negative_runtime_candidate_path(label, candidate_index)
    strategy_enum = NEGATIVE_POC_STRATEGY_BY_SKILL.get(generation.selected_skill)
    strategy = strategy_enum.value if strategy_enum else ""
    note = generation.candidate_note
    _write_text(candidate_path, generation.candidate_source)
    candidate_compile = compile_poc_file(candidate_path)
    observation = NegativePocCandidateObservation(
        candidate_label=f"neg_poc_{candidate_index}",
        negative_poc_path=candidate_path,
        strategy=strategy,
        deweaponization_note=note,
        compile_result=candidate_compile,
    )
    if not candidate_compile.success:
        return [observation]
    candidate_dependencies = infer_poc_dependencies_from_file(candidate_path)
    install_poc_dependencies(candidate_dependencies)
    candidate_execution, candidate_capture = run_poc_in_attacker_with_capture(
        candidate_path,
        execution_plan,
        execution_command,
        victim_port=victim_port,
    )
    observation.validation_result = candidate_execution
    observation.victim_capture_result = candidate_capture
    return [observation]


def _local_poc_refine_feedback(
    *,
    reason: str,
    failure_kind: str,
    missing_signals: list[str] | None = None,
    request_sufficient: bool = False,
) -> PocJudgeResult:
    return PocJudgeResult(
        should_proceed=False,
        reason=reason,
        missing_signals=missing_signals or [],
        failure_owner=PocFailureOwner.poc_refine,
        failure_kind=failure_kind,
        repair_request=reason,
        request_sufficient=request_sufficient,
    )


async def _prepare_semantic_variants(
    *,
    state: WorkflowState,
    cve_summary: CVESummary,
    label: str,
    original_source: str,
    execution_plan: PocExecutionPlan,
    approved_command: str,
    original_capture: VictimCaptureResult,
    capture_port: int,
    cancel_check=None,
) -> tuple[list[PocVariantObservation], bool, str]:
    """Generate one agent-selected positive variant per skill sub-loop.

    Applicability lives with the agent and the currently exposed skill
    descriptions. The controller does not pre-compute eligible specs. It only
    enforces skill visibility/load state, type uniqueness, retry limits, and the
    existing compile/execute/capture/judge contracts.
    """

    if not settings.use_semantic_poc_variants:
        state.history.append({
            "phase": "semantic_variant_prepare",
            "label": label,
            "status": "disabled_by_configuration",
        })
        return [], True, ""

    max_variants = max(0, settings.max_variant_pocs)
    if max_variants == 0:
        state.history.append({
            "phase": "semantic_variant_prepare",
            "label": label,
            "status": "disabled_by_max_variants",
            "max_variants": 0,
        })
        return [], True, ""

    observations: list[PocVariantObservation] = []
    failures: list[str] = []
    accepted_skill_names: set[str] = set()
    exhausted_skill_names: set[str] = set()
    retry_counts: dict[str, int] = {}
    repair_feedback = ""
    max_attempts = max(1, settings.semantic_variant_max_attempts)
    max_generation_rounds = max(1, len(POC_MUTATION_OPERATOR_BY_SKILL) * max_attempts + 1)

    state.history.append({
        "phase": "semantic_variant_prepare",
        "label": label,
        "status": "agent_selection_started",
        "available_skill_count": len(POC_MUTATION_OPERATOR_BY_SKILL),
    })

    for generation_round in range(1, max_generation_rounds + 1):
        _check_cancel(cancel_check)
        blocked_skill_names = accepted_skill_names | exhausted_skill_names
        try:
            generation = await generate_poc_variant(
                PocVariantGenInput(
                    cve_id=cve_summary.cve_id,
                    cve_description=cve_summary.description,
                    original_poc_source=original_source,
                    captured_payload=original_capture.payload_excerpt,
                    execution_plan=execution_plan,
                    repair_feedback=repair_feedback,
                    vulnerability_document=state.vulnerability_document,
                ),
                blocked_skill_names=blocked_skill_names,
            )
        except (JobCancelled, InfrastructureUnavailable):
            raise
        except Exception as exc:
            reason = f"variant generation raised {type(exc).__name__}: {exc}"
            failures.append(reason)
            repair_feedback = reason
            state.history.append({
                "phase": "semantic_variant_prepare",
                "label": label,
                "status": "generation_exception",
                "round": generation_round,
                "error": reason,
            })
            continue

        if generation.status == CandidateGenerationStatus.no_applicable_candidate:
            state.history.append({
                "phase": "semantic_variant_prepare",
                "label": label,
                "status": "no_applicable_candidate",
                "reason": generation.reason,
                "accepted_count": len(accepted_skill_names),
                "exhausted_count": len(exhausted_skill_names),
            })
            complete = not failures
            failure_reason = "; ".join(failures)
            log_stage(
                "semantic_variant_prepare",
                "ok" if complete else "warning",
                {"label": label},
                output_data={
                    "accepted_skill_count": len(accepted_skill_names),
                    "reason": generation.reason,
                },
                error=failure_reason or None,
            )
            return observations, complete, failure_reason

        skill_name = generation.selected_skill.strip()
        spec = mutation_spec_from_skill(skill_name)
        if spec is None or skill_name in blocked_skill_names:
            reason = (
                f"controller rejected unsupported or already-hidden skill: "
                f"{skill_name or '(empty)'}"
            )
            failures.append(reason)
            repair_feedback = reason
            state.history.append({
                "phase": "semantic_variant_prepare",
                "label": label,
                "status": "invalid_selected_skill",
                "round": generation_round,
                "error": reason,
            })
            continue

        attempt = retry_counts.get(skill_name, 0) + 1
        observation = PocVariantObservation(
            spec=spec,
            runtime_path=_semantic_variant_runtime_path(label, spec),
            generation_result=generation,
            generation_attempts=attempt,
        )

        if not generation.variant_source.strip():
            observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
            observation.failure_kind = "generation_failed"
            observation.failure_reason = generation.reason or "agent returned no variant source"
        elif generation.variant_source == original_source:
            observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
            observation.failure_kind = "variant_unchanged"
            observation.failure_reason = "variant source is identical to the original PoC"
        else:
            _write_text(observation.runtime_path, generation.variant_source)
            observation.compile_result = compile_poc_file(observation.runtime_path)
            if not observation.compile_result.success:
                observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
                observation.failure_kind = "variant_syntax_failed"
                observation.failure_reason = (
                    observation.compile_result.stderr
                    or observation.compile_result.stdout
                    or "variant compilation failed"
                )
            else:
                execution_result, capture_result = run_poc_in_attacker_with_capture(
                    observation.runtime_path,
                    execution_plan,
                    approved_command,
                    victim_port=capture_port,
                )
                observation.execution_result = execution_result
                observation.victim_capture_result = capture_result
                _raise_for_infrastructure_failure(execution_result)
                if not execution_result.poc_executed:
                    observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
                    observation.failure_kind = "variant_runtime_failed"
                    observation.failure_reason = (
                        execution_result.stderr
                        or execution_result.stdout
                        or "variant PoC did not execute"
                    )
                elif not capture_result.payload_received:
                    observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
                    observation.failure_kind = "variant_runtime_failed"
                    observation.failure_reason = (
                        capture_result.failure_reason
                        or capture_result.stderr
                        or "variant did not emit captured traffic"
                    )
                else:
                    invariants_ok, invariant_reason = verify_capture_invariants(
                        original_capture.payload_excerpt,
                        capture_result.payload_excerpt,
                        spec,
                    )
                    observation.capture_invariants_passed = invariants_ok
                    if not invariants_ok:
                        observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
                        observation.failure_kind = "variant_plan_mismatch"
                        observation.failure_reason = invariant_reason
                    elif settings.use_poc_variant_judge:
                        try:
                            judge_result = await judge_poc_variant(
                                PocVariantJudgeInput(
                                    cve_id=cve_summary.cve_id,
                                    cve_description=cve_summary.description,
                                    original_source=original_source,
                                    variant_source=generation.variant_source,
                                    original_captured_payload=original_capture.payload_excerpt,
                                    variant_captured_payload=capture_result.payload_excerpt,
                                    execution_plan=execution_plan,
                                    spec=spec,
                                    generation_result=generation,
                                    vulnerability_document=state.vulnerability_document,
                                )
                            )
                        except Exception as exc:
                            observation.failure_owner = PocVariantFailureOwner.poc_variant_judge
                            observation.failure_kind = "variant_judge_failed"
                            observation.failure_reason = (
                                f"variant judge raised {type(exc).__name__}: {exc}"
                            )
                        else:
                            observation.judge_result = judge_result
                            if judge_result.judge_error:
                                observation.failure_owner = PocVariantFailureOwner.poc_variant_judge
                                observation.failure_kind = "variant_judge_failed"
                                observation.failure_reason = (
                                    judge_result.reason or "variant judge returned no verdict"
                                )
                            elif not judge_result.should_accept:
                                observation.failure_owner = PocVariantFailureOwner.poc_variant_gen
                                observation.failure_kind = "variant_judge_rejected"
                                observation.failure_reason = judge_result.reason
                                repair_feedback = judge_result.repair_request or judge_result.reason
                    else:
                        observation.accepted = True

                    if observation.judge_result and observation.judge_result.should_accept:
                        observation.accepted = True

        if observation.accepted:
            observation.failure_owner = None
            observation.failure_kind = ""
            observation.failure_reason = ""
            accepted_skill_names.add(skill_name)
            retry_counts.pop(skill_name, None)
            repair_feedback = ""
            state.history.append({
                "phase": "semantic_variant_prepare",
                "label": label,
                "round": generation_round,
                "spec_id": spec.spec_id,
                "operator": spec.operator.value,
                "operator_version": spec.operator_version,
                "status": "accepted",
                "attempts": attempt,
                "variant_judge": (
                    "accepted"
                    if observation.judge_result and observation.judge_result.should_accept
                    else "disabled"
                ),
            })
            if len(accepted_skill_names) >= max_variants:
                observations.append(observation)
                state.history.append({
                    "phase": "semantic_variant_prepare",
                    "label": label,
                    "status": "accepted_limit_reached",
                    "accepted_count": len(accepted_skill_names),
                    "max_variants": max_variants,
                })
                return observations, True, ""
        else:
            observation.accepted = False
            retry_counts[skill_name] = attempt
            if not observation.failure_reason:
                observation.failure_reason = "variant generation did not produce an accepted candidate"
            if not repair_feedback:
                repair_feedback = observation.failure_reason
            status = (
                "judge_rejected"
                if observation.failure_kind == "variant_judge_rejected"
                else "candidate_failed"
            )
            state.history.append({
                "phase": "semantic_variant_prepare",
                "label": label,
                "round": generation_round,
                "spec_id": spec.spec_id,
                "operator": spec.operator.value,
                "operator_version": spec.operator_version,
                "status": status,
                "attempt": attempt,
                "defects": observation.judge_result.defects if observation.judge_result else [],
                "repair_request": repair_feedback,
                "error": observation.failure_reason,
            })
            if attempt >= max_attempts:
                exhausted_skill_names.add(skill_name)
                failure = f"{spec.spec_id}: {observation.failure_reason}"
                failures.append(failure)
                state.history.append({
                    "phase": "semantic_variant_prepare",
                    "label": label,
                    "spec_id": spec.spec_id,
                    "operator": spec.operator.value,
                    "operator_version": spec.operator_version,
                    "status": "skill_exhausted",
                    "failure_owner": (
                        observation.failure_owner.value
                        if observation.failure_owner
                        else PocVariantFailureOwner.poc_variant_gen.value
                    ),
                    "failure_kind": observation.failure_kind,
                    "error": observation.failure_reason,
                    "attempts": attempt,
                })
        observations.append(observation)

    reason = "; ".join(failures) or "semantic variant generation budget exhausted"
    state.history.append({
        "phase": "semantic_variant_prepare",
        "label": label,
        "status": "generation_budget_exhausted",
        "accepted_count": len(accepted_skill_names),
        "exhausted_count": len(exhausted_skill_names),
        "error": reason,
    })
    return observations, False, reason


def _replay_semantic_variants(
    *,
    rule_text: str,
    cve_id: str,
    prepared_poc: PreparedPoc,
    control_validation: ValidationResult,
    iteration: int,
    state: WorkflowState,
) -> tuple[SemanticVariantReplaySession, list[RuleValidationCaseResult], list[str]]:
    """Replay all preflighted variants in the already-loaded rule session."""

    control_sids = list(control_validation.own_alert_sids)
    target_sid = min(control_sids) if control_sids else None
    session = SemanticVariantReplaySession(
        positive_label=prepared_poc.label,
        target_sid=target_sid,
        control_sids=control_sids,
        control_succeeded=bool(control_validation.success and target_sid is not None),
        control_failure_reason="" if control_validation.success else (
            control_validation.failure_reason
            or control_validation.alert_log_excerpt
            or "original positive PoC did not trigger the rule set"
        ),
    )
    cases: list[RuleValidationCaseResult] = []
    non_rule_failures: list[str] = []

    if not session.control_succeeded:
        session.failure_reason = session.control_failure_reason
        if not control_validation.poc_executed:
            non_rule_failures.append(
                f"{prepared_poc.label}: original control PoC failed during replay: "
                f"{session.control_failure_reason}"
            )
        elif control_validation.failure_reason in _INFRASTRUCTURE_FAILURES:
            non_rule_failures.append(
                f"{prepared_poc.label}: replay environment failed: "
                f"{session.control_failure_reason}"
            )
        return session, cases, non_rule_failures

    if not prepared_poc.semantic_variant_preparation_complete:
        session.failure_reason = prepared_poc.semantic_variant_preparation_failure
        non_rule_failures.append(
            f"{prepared_poc.label}: semantic variant preparation incomplete: "
            f"{prepared_poc.semantic_variant_preparation_failure}"
        )

    # Preparation keeps every attempt for audit. Replay only the last attempt
    # per mutation type: an earlier rejected attempt is obsolete when the same
    # spec is successfully regenerated and judged later.
    latest_by_spec: dict[str, PocVariantObservation] = {}
    for observation in prepared_poc.semantic_variants:
        latest_by_spec.pop(observation.spec.spec_id, None)
        latest_by_spec[observation.spec.spec_id] = observation
    replay_observations = list(latest_by_spec.values())

    for observation in replay_observations:
        case_label = f"{prepared_poc.label}:{observation.spec.spec_id}"
        if not observation.accepted:
            failure_owner = (
                observation.failure_owner
                or PocVariantFailureOwner.poc_variant_gen
            )
            case = SemanticVariantCaseResult(
                label=case_label,
                spec_id=observation.spec.spec_id,
                operator=observation.spec.operator.value,
                operator_version=observation.spec.operator_version,
                source_path=observation.runtime_path,
                target_sid=target_sid,
                control_sids=control_sids,
                failure_owner=failure_owner,
                failure_kind=observation.failure_kind or "variant_preparation_failed",
                failure_reason=observation.failure_reason,
            )
            session.cases.append(case)
            if failure_owner != PocVariantFailureOwner.rule_gen:
                non_rule_failures.append(f"{case_label}: {case.failure_reason}")
            continue

        _case_offset = get_eve_log_offset()
        execution = run_poc_in_attacker(
            observation.runtime_path,
            prepared_poc.execution_plan,
            prepared_poc.approved_command,
        )
        observation.execution_result = execution
        if not execution.poc_executed:
            case = SemanticVariantCaseResult(
                label=case_label,
                spec_id=observation.spec.spec_id,
                operator=observation.spec.operator.value,
                operator_version=observation.spec.operator_version,
                source_path=observation.runtime_path,
                target_sid=target_sid,
                control_sids=control_sids,
                failure_owner=PocVariantFailureOwner.replay_environment,
                failure_kind="variant_runtime_failed",
                failure_reason=(
                    execution.stderr
                    or execution.stdout
                    or "variant PoC failed during rule replay"
                ),
            )
            session.cases.append(case)
            non_rule_failures.append(f"{case_label}: {case.failure_reason}")
            continue

        validation = validate_rule_set_from_attacker(
            rule_text,
            execution,
            _case_offset,
            expected_cve_id=cve_id,
        )
        matched_control_sids = sorted(
            set(validation.own_alert_sids).intersection(control_sids)
        )
        matched_target = bool(matched_control_sids)
        matched_sid = matched_control_sids[0] if matched_control_sids else target_sid
        case = SemanticVariantCaseResult(
            label=case_label,
            spec_id=observation.spec.spec_id,
            operator=observation.spec.operator.value,
            operator_version=observation.spec.operator_version,
            source_path=observation.runtime_path,
            target_sid=matched_sid,
            control_sids=control_sids,
            variant_sids=validation.alert_sids,
            poc_executed=validation.poc_executed,
            matched_target_sid=matched_target,
            success=matched_target,
            failure_owner=None if matched_target else PocVariantFailureOwner.rule_gen,
            failure_kind="" if matched_target else "variant_rule_missed",
            failure_reason="" if matched_target else (
                "variant executed but did not trigger any control SID "
                + ", ".join(str(sid) for sid in control_sids)
            ),
            alert_log_excerpt=validation.alert_log_excerpt,
        )
        session.cases.append(case)
        cases.append(
            RuleValidationCaseResult(
                label=case_label,
                kind="positive_variant",
                success=case.success,
                poc_executed=case.poc_executed,
                alert_detected=validation.alert_detected,
                expected_cve_id=validation.expected_cve_id,
                own_alert_sids=validation.own_alert_sids,
                cross_alert_sids=validation.cross_alert_sids,
                matched_rule_cves=validation.matched_rule_cves,
                alert_wait_seconds=validation.alert_wait_seconds,
                failure_reason=case.failure_reason,
                alert_log_excerpt=case.alert_log_excerpt,
                note=_variant_feedback_note(observation),
                source_diff=(
                    _source_diff_from_positive(
                        prepared_poc,
                        observation.runtime_path,
                        changed_role="variant_poc",
                    )
                    if not case.success
                    else ""
                ),
                target_sid=matched_sid,
                mutation_spec_id=observation.spec.spec_id,
            )
        )
        state.history.append({
            "phase": "semantic_variant_replay",
            "iteration": iteration,
            "label": prepared_poc.label,
            "spec_id": observation.spec.spec_id,
            "operator": observation.spec.operator.value,
            "operator_version": observation.spec.operator_version,
            "target_sid": matched_sid,
            "variant_sids": validation.alert_sids,
            "status": "passed" if matched_target else "rule_missed",
        })

    expected_case_count = len(replay_observations)
    session.session_complete = (
        prepared_poc.semantic_variant_preparation_complete
        and len(session.cases) == expected_case_count
    )
    session.all_variants_passed = (
        session.session_complete
        and all(case.success for case in session.cases)
    )
    if not session.failure_reason and not session.all_variants_passed:
        missed = [case.spec_id for case in session.cases if not case.success]
        session.failure_reason = (
            "variant rule misses: " + ", ".join(missed)
            if missed
            else "semantic variant session did not complete"
        )
    return session, cases, non_rule_failures


async def _prepare_one_poc(
    state: WorkflowState,
    cve_summary: CVESummary,
    poc_candidate: ExploitCandidate,
    original_poc_source: str,
    poc_path: str,
    label: str,
    cancel_check=None,
) -> PreparedPoc | None:
    state.poc_candidates.append(poc_candidate)
    runtime_path = _runtime_poc_path(label)

    poc_file = Path(poc_path)
    if validate_python_file(poc_file):
        state.history.append({"phase": "poc_prepare", "label": label, "status": "python_poc_detected"})
    elif validate_raw_http(poc_file):
        state.history.append({"phase": "poc_prepare", "label": label, "status": "raw_http_poc_detected"})
        original_poc_source = convert_rawhttp_to_requests(original_poc_source)
    else:
        state.history.append({"phase": "poc_prepare", "label": label, "status": "not_python_poc_detected"})
        generated_poc_result = await generate_poc(
            PocGeneratorInput(
                cve_id=cve_summary.cve_id,
                cve_description=cve_summary.description,
                exploit=poc_candidate,
                poc_source=original_poc_source,
                victim_base_url=f"http://victim:{state.victim_port}",
                vulnerability_document=state.vulnerability_document,
            )
        )
        if not generated_poc_result.should_continue:
            state.history.append({
                "phase": "poc_prepare",
                "label": label,
                "status": "poc_generation_skipped_no_core_logic",
                "detected_format": generated_poc_result.detected_format,
                "reason": generated_poc_result.reason,
            })
            return None
        state.generated_poc_results.append(generated_poc_result)
        original_poc_source = generated_poc_result.generated_python_poc
        state.history.append({
            "phase": "poc_prepare",
            "label": label,
            "status": "poc_generation_succeeded",
            "detected_format": generated_poc_result.detected_format,
            "reason": generated_poc_result.reason,
        })

    previous_poc_compile_error = ""
    previous_poc_runtime_error = ""
    current_poc_source = original_poc_source
    refine_hint: PocExecutionPlan | None = None
    mock_attempted = False
    mock_build_failed = False
    pending_mock_repair: dict[str, Any] | None = None
    mock_repair_attempts = 0
    pending_refine_judge: PocJudgeResult | None = None
    pending_captured_payload = ""
    last_poc_execution_plan: PocExecutionPlan | None = None

    for iteration in range(1, settings.max_iterations + 1):
        _check_cancel(cancel_check)
        state.iteration_count = iteration
        log_stage("planner_poc_prepare_start", "ok", {"iteration": iteration, "cve_id": cve_summary.cve_id, "label": label})

        if pending_mock_repair is not None and last_poc_execution_plan is not None:
            poc_execution_plan = last_poc_execution_plan
        else:
            poc_execution_plan = await refine_poc(
                PocRefineInput(
                    cve_id=cve_summary.cve_id,
                    cve_description=cve_summary.description,
                    exploit=poc_candidate,
                    poc_source=current_poc_source,
                    previous_compile_error=previous_poc_compile_error,
                    previous_runtime_error=previous_poc_runtime_error,
                    previous_judge_result=pending_refine_judge,
                    previous_captured_payload=pending_captured_payload,
                    vulnerability_intel=state.vulnerability_intel,
                    vulnerability_document=state.vulnerability_document,
                )
            )
            pending_refine_judge = None
            pending_captured_payload = ""
        last_poc_execution_plan = poc_execution_plan

        # 协议分类字段由 refine 第一职责输出。首轮锁定 hint,后续轮不重判。
        if refine_hint is None:
            refine_hint = poc_execution_plan
            state.history.append({
                "phase": "poc_classify",
                "label": label,
                "status": poc_execution_plan.protocol_class,
                "victim_mode": poc_execution_plan.victim_mode.value,
                "should_continue": poc_execution_plan.should_continue,
                "reason": poc_execution_plan.classification_reason,
            })

        if not poc_execution_plan.should_continue:
            raise PocUnsupported(
                poc_execution_plan.classification_reason or "poc_refine marked should_continue=false",
                cve_id=cve_summary.cve_id,
                label=label,
            )

        if not poc_execution_plan.patched_source:
            previous_poc_compile_error = "poc_refine returned no patched_source"
            state.history.append({"phase": "poc_prepare", "label": label, "iteration": iteration, "status": "no_patched_source", "error": previous_poc_compile_error})
            log_stage("poc_prepare", "error", error=f"no patched_source [{label}][iter={iteration}]")
            continue
        patched_poc_source = poc_execution_plan.patched_source

        _write_text(runtime_path, patched_poc_source)
        compile_result = compile_poc_file(runtime_path)
        if not compile_result.success:
            previous_poc_compile_error = compile_result.stderr or compile_result.stdout
            state.history.append({"phase": "poc_prepare", "label": label, "iteration": iteration, "status": "compile_failed", "error": previous_poc_compile_error})
            continue
        current_poc_source = patched_poc_source

        if poc_execution_plan.victim_mode == PocVictimMode.mock:
            if pending_mock_repair is not None:
                if mock_repair_attempts >= settings.mock_repair_max_attempts:
                    previous_poc_runtime_error = (
                        "mock repair limit reached; switch to scaffold or "
                        "remove the mock-only response dependency"
                    )
                    pending_mock_repair = None
                    mock_build_failed = True
                    state.history.append({
                        "phase": "mock_build",
                        "label": label,
                        "iteration": iteration,
                        "status": "repair_limit_reached",
                        "error": previous_poc_runtime_error,
                    })
                    continue
                mock_repair_attempts += 1
                mock_result = await _try_build_environment_for_poc(
                    state,
                    cve_summary.cve_id,
                    label,
                    poc_source=patched_poc_source,
                    refine_hint=poc_execution_plan,
                    repair_feedback=str(
                        pending_mock_repair.get("repair_feedback") or ""
                    ),
                    repair_context=pending_mock_repair,
                )
                pending_mock_repair = None
                if mock_result and mock_result.success:
                    state.mock_env_result = mock_result
                    state.victim_port = mock_result.listen_port
                    mock_build_failed = False
                    state.history.append({
                        "phase": "mock_build",
                        "label": label,
                        "iteration": iteration,
                        "status": "repaired",
                        "port": mock_result.listen_port,
                    })
                else:
                    mock_build_failed = True
                    previous_poc_runtime_error = (
                        "mock environment repair failed: "
                        + (
                            mock_result.failure_reason
                            if mock_result and mock_result.failure_reason
                            else "no mock repair result"
                        )
                    )
                    state.history.append({
                        "phase": "mock_build",
                        "label": label,
                        "iteration": iteration,
                        "status": "repair_failed",
                        "error": previous_poc_runtime_error,
                    })
                    continue
            elif mock_build_failed:
                previous_poc_runtime_error = (
                    "victim_mode='mock' was selected, but the mock environment "
                    "could not be built; switch to scaffold only if the response "
                    "dependency is removed"
                )
                state.history.append({
                    "phase": "mock_build",
                    "label": label,
                    "iteration": iteration,
                    "status": "mock_unavailable",
                    "error": previous_poc_runtime_error,
                })
                continue
            elif state.mock_env_result is None and not mock_attempted:
                mock_attempted = True
                mock_result = await _try_build_environment_for_poc(
                    state,
                    cve_summary.cve_id,
                    label,
                    poc_source=patched_poc_source,
                    refine_hint=poc_execution_plan,
                )
                if mock_result and mock_result.success:
                    state.mock_env_result = mock_result
                    state.victim_port = mock_result.listen_port
                    state.history.append({
                        "phase": "mock_build",
                        "label": label,
                        "status": "succeeded",
                        "port": mock_result.listen_port,
                    })
                else:
                    mock_build_failed = True
                    previous_poc_runtime_error = (
                        "mock environment build failed: "
                        + (
                            mock_result.failure_reason
                            if mock_result and mock_result.failure_reason
                            else "no mock built"
                        )
                    )
                    state.mock_env_result = _build_fallback_victim()
                    state.victim_port = state.mock_env_result.listen_port
                    state.history.append({
                        "phase": "mock_build",
                        "label": label,
                        "iteration": iteration,
                        "status": "failed",
                        "error": previous_poc_runtime_error,
                    })
                    state.history.append({
                        "phase": "mock_build",
                        "label": label,
                        "iteration": iteration,
                        "status": "fallback_to_victim",
                        "port": state.mock_env_result.listen_port,
                    })
                    continue

        refined_command = poc_execution_plan.example_command.strip()
        effective_command = build_effective_python_command(
            runtime_path,
            refined_command,
        )
        dependencies = infer_poc_dependencies_from_file(runtime_path)
        install_poc_dependencies(dependencies)
        capture_port = _capture_port_for_plan(
            poc_execution_plan,
            state.victim_port,
        )
        execution_result, capture_result = run_poc_in_attacker_with_capture(
            runtime_path,
            poc_execution_plan,
            refined_command,
            victim_port=capture_port,
        )
        _raise_for_infrastructure_failure(execution_result)
        execution_failures: list[str] = []
        if not execution_result.poc_executed:
            execution_failure = (
                execution_result.stderr
                or execution_result.stdout
                or "PoC execution failed before sending the expected request"
            )
            execution_failures.append(execution_failure)
            previous_poc_runtime_error = execution_failure
            state.history.append({
                "phase": "poc_prepare",
                "label": label,
                "iteration": iteration,
                "status": "poc_execution_failed",
                "error": execution_failure,
                "command": effective_command,
            })
            if poc_execution_plan.victim_mode != PocVictimMode.mock:
                pending_refine_judge = _local_poc_refine_feedback(
                    reason=execution_failure,
                    failure_kind="poc_execution_failed",
                    missing_signals=["valid_poc_execution"],
                )
                pending_captured_payload = capture_result.payload_excerpt
                continue
        if not capture_result.payload_received:
            capture_failure = capture_result.failure_reason or capture_result.stderr or "poc executed but victim did not receive any HTTP payload from attacker"
            execution_failures.append(capture_failure)
            previous_poc_runtime_error = capture_failure
            state.history.append({"phase": "poc_prepare", "label": label, "iteration": iteration, "status": "victim_capture_failed", "error": capture_failure, "command": effective_command})
            if poc_execution_plan.victim_mode != PocVictimMode.mock:
                pending_refine_judge = _local_poc_refine_feedback(
                    reason=capture_failure,
                    failure_kind="victim_capture_failed",
                    missing_signals=["outbound_attack_request"],
                )
                pending_captured_payload = capture_result.payload_excerpt
                continue

        if capture_result.payload_received:
            state.history.append({"phase": "poc_prepare", "label": label, "iteration": iteration, "status": "victim_payload_captured", "payload_excerpt": capture_result.payload_excerpt[:500], "command": effective_command})
        execution_failure = "; ".join(execution_failures)
        poc_judge_result = await judge_poc(
            PocJudgeInput(
                cve_id=cve_summary.cve_id,
                cve_description=cve_summary.description,
                exploit=poc_candidate,
                poc_source=patched_poc_source,
                captured_payload=capture_result.payload_excerpt,
                poc_returncode=0 if execution_result.poc_executed else 1,
                execution_command=effective_command,
                victim_mode=poc_execution_plan.victim_mode.value,
                execution_failure=execution_failure,
                execution_plan=poc_execution_plan,
                mock_env_result=(
                    state.mock_env_result
                    if poc_execution_plan.victim_mode == PocVictimMode.mock
                    else None
                ),
                vulnerability_intel=state.vulnerability_intel,
                vulnerability_document=state.vulnerability_document,
            )
        )
        if not poc_judge_result.should_proceed:
            previous_poc_runtime_error = poc_judge_result.reason or "captured payload is not suitable for rule generation"
            failure_owner = (
                poc_judge_result.failure_owner
                or PocFailureOwner.poc_refine
            )
            if (
                failure_owner == PocFailureOwner.mock_build
                and poc_execution_plan.victim_mode == PocVictimMode.mock
            ):
                pending_mock_repair = {
                    "repair_feedback": (
                        poc_judge_result.repair_request
                        or poc_judge_result.reason
                    ),
                    "poc_judge_result": poc_judge_result.model_dump(mode="json"),
                    "captured_payload": capture_result.payload_excerpt,
                }
                state.history.append({
                    "phase": "poc_judge",
                    "label": label,
                    "iteration": iteration,
                    "status": "mock_repair_requested",
                    "error": previous_poc_runtime_error,
                    "failure_kind": poc_judge_result.failure_kind,
                    "repair_request": poc_judge_result.repair_request,
                    "command": effective_command,
                })
            else:
                pending_refine_judge = poc_judge_result
                pending_captured_payload = capture_result.payload_excerpt
                state.history.append({
                    "phase": "poc_judge",
                    "label": label,
                    "iteration": iteration,
                    "status": "poc_refine_requested",
                    "error": previous_poc_runtime_error,
                    "missing_signals": poc_judge_result.missing_signals,
                    "failure_kind": poc_judge_result.failure_kind,
                    "repair_request": poc_judge_result.repair_request,
                    "command": effective_command,
                })
            log_stage("poc_judge", "error", error=f"judge rejected [{label}][iter={iteration}]: {previous_poc_runtime_error[:300]}")
            continue

        _append_command_usage(runtime_path,refined_command)

        semantic_variants, semantic_variants_complete, semantic_variant_failure = (
            await _prepare_semantic_variants(
                state=state,
                cve_summary=cve_summary,
                label=label,
                original_source=patched_poc_source,
                execution_plan=poc_execution_plan,
                approved_command=refined_command,
                original_capture=capture_result,
                capture_port=capture_port,
                cancel_check=cancel_check,
            )
        )

        # The full negative-PoC generation loop (generate → build → judge →
        # accumulate/retry) lives in ``_run_negative_poc_loop`` so the logic is
        # testable in isolation and ``_prepare_one_poc`` stays focused on wiring
        # the result into a ``PreparedPoc``.
        if settings.use_negative_pocs:
            accumulated_negatives = await _run_negative_poc_loop(
                cve_summary=cve_summary,
                state=state,
                label=label,
                iteration=iteration,
                patched_poc_source=patched_poc_source,
                poc_execution_plan=poc_execution_plan,
                approved_command=refined_command,
                poc_candidate=poc_candidate,
                poc_judge_result=poc_judge_result,
                capture_port=capture_port,
                cancel_check=cancel_check,
            )
        else:
            accumulated_negatives = []
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "iteration": iteration,
                "status": "disabled_by_experiment",
            })
        if accumulated_negatives is None:
            return None
        return PreparedPoc(
            label=label,
            path=poc_path,
            runtime_path=runtime_path,
            approved_command=refined_command,
            effective_command=effective_command,
            negative_candidates=accumulated_negatives,
            semantic_variants=semantic_variants,
            semantic_variant_preparation_complete=semantic_variants_complete,
            semantic_variant_preparation_failure=semantic_variant_failure,
            execution_plan=poc_execution_plan,
            compile_result=compile_result,
            validation_result=execution_result,
            victim_capture_result=capture_result,
            poc_judge_result=poc_judge_result,
        )

    return None


def _candidate_failure_detail(history_entries: list[dict[str, Any]]) -> str:
    for entry in reversed(history_entries):
        detail = entry.get("error") or entry.get("reason")
        if detail:
            return str(detail)
    return "candidate preparation returned no prepared PoC"


async def _prepare_poc_candidates(
    *,
    state: WorkflowState,
    cve_summary: CVESummary,
    poc_inputs: list[tuple[ExploitCandidate, str]],
    cancel_check=None,
) -> tuple[list[PreparedPoc], PocUnsupported | None]:
    """Prepare every candidate independently and keep the usable ones.

    A malformed or low-information PoC must not prevent later searchsploit
    candidates from being evaluated. ``PocUnsupported`` is candidate-scoped;
    infrastructure failures are intentionally not caught here.
    """
    prepared_pocs: list[PreparedPoc] = []
    last_unsupported: PocUnsupported | None = None

    for idx, (poc_candidate, original_poc_source) in enumerate(poc_inputs, start=1):
        label = f"poc_{idx}"
        state.history.append(build_exploit_metadata(poc_candidate, original_poc_source))
        history_start = len(state.history)
        try:
            prepared = await _prepare_one_poc(
                state,
                cve_summary,
                poc_candidate,
                original_poc_source,
                poc_candidate.path,
                label,
                cancel_check=cancel_check,
            )
        except PocUnsupported as exc:
            last_unsupported = exc
            state.history.append({
                "phase": "poc_prepare",
                "label": label,
                "candidate_path": poc_candidate.path,
                "status": "candidate_unsupported",
                "error": str(exc),
            })
            log_stage(
                "poc_prepare",
                "warning",
                {"label": label, "candidate_path": poc_candidate.path},
                error=f"candidate unsupported; trying next candidate: {exc}",
            )
            continue

        if prepared is None:
            failure_detail = _candidate_failure_detail(state.history[history_start:])
            state.history.append({
                "phase": "poc_prepare",
                "label": label,
                "candidate_path": poc_candidate.path,
                "status": "candidate_preparation_failed",
                "error": failure_detail,
            })
            log_stage(
                "poc_prepare",
                "warning",
                {"label": label, "candidate_path": poc_candidate.path},
                error=f"candidate preparation failed; trying next candidate: {failure_detail}",
            )
            continue

        prepared_pocs.append(prepared)

    return prepared_pocs, last_unsupported


async def _run_negative_poc_loop(
    *,
    cve_summary: CVESummary,
    state: WorkflowState,
    label: str,
    iteration: int,
    patched_poc_source: str,
    poc_execution_plan: PocExecutionPlan,
    approved_command: str,
    poc_candidate: ExploitCandidate,
    poc_judge_result: PocJudgeResult,
    capture_port: int,
    cancel_check=None,
) -> list[NegativePocCandidateObservation] | None:
    """Generate one agent-selected negative candidate per clean sub-loop.

    A rejected type remains visible until that type reaches its retry limit.
    Accepted and exhausted types are removed from the next run's skill toolset.
    ``no_applicable_candidate`` ends generation immediately without the
    controller attempting to judge the semantic reason. If a later stage times
    out or the global generation budget is exhausted, already accepted
    candidates are preserved rather than silently discarded.
    """
    del poc_judge_result
    max_neg_poc = max(1, settings.max_neg_poc)
    max_attempts = max(0, settings.negative_poc_max_rounds)
    if max_attempts == 0:
        state.history.append({
            "phase": "negative_poc_prepare",
            "label": label,
            "iteration": iteration,
            "status": "disabled_by_retry_limit",
        })
        return None

    stage_timeout = (
        settings.negative_poc_stage_timeout
        if settings.negative_poc_stage_timeout > 0
        else None
    )
    accumulated_negatives: list[NegativePocCandidateObservation] = []
    passed_negative_notes: list[str] = []
    accepted_skill_names: set[str] = set()
    exhausted_skill_names: set[str] = set()
    retry_counts: dict[str, int] = {}
    failed_neg_pocs: list[dict[str, str]] = []
    candidate_serial = 0
    max_generation_rounds = len(NEGATIVE_POC_STRATEGY_BY_SKILL) * max_attempts + 1

    for negative_iteration in range(1, max_generation_rounds + 1):
        _check_cancel(cancel_check)
        blocked_skill_names = accepted_skill_names | exhausted_skill_names
        try:
            negative_generation = await asyncio.wait_for(
                generate_negative_poc(
                    NegativePocGenInput(
                        cve_id=cve_summary.cve_id,
                        cve_description=cve_summary.description,
                        exploit=poc_candidate,
                        positive_poc_source=patched_poc_source,
                        positive_execution_plan=poc_execution_plan,
                        vulnerability_intel=state.vulnerability_intel,
                        vulnerability_document=state.vulnerability_document,
                        failed_neg_pocs=failed_neg_pocs,
                        passed_candidate_notes=passed_negative_notes,
                    ),
                    blocked_skill_names=blocked_skill_names,
                ),
                timeout=stage_timeout,
            )
        except TimeoutError:
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "iteration": iteration,
                "negative_iteration": negative_iteration,
                "status": "negative_generation_timeout",
                "error": f"negative PoC generation exceeded {stage_timeout} seconds",
            })
            return accumulated_negatives or None

        if negative_generation.status == CandidateGenerationStatus.no_applicable_candidate:
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "iteration": iteration,
                "negative_iteration": negative_iteration,
                "status": "no_applicable_candidate",
                "reason": negative_generation.reason,
                "passed_count": len(accumulated_negatives),
            })
            return accumulated_negatives

        skill_name = negative_generation.selected_skill.strip()
        if skill_name not in NEGATIVE_POC_STRATEGY_BY_SKILL or skill_name in blocked_skill_names:
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "iteration": iteration,
                "status": "invalid_selected_skill",
                "error": skill_name or "(empty)",
            })
            failed_neg_pocs = [{
                "failed_reason": "select exactly one skill from the current list and load it",
                "negative_poc_source": "",
            }]
            continue

        candidate_serial += 1
        latest_candidates = await _build_negative_candidate(
            label,
            poc_execution_plan,
            approved_command,
            negative_generation,
            victim_port=capture_port,
            candidate_index=candidate_serial,
        )
        candidate = latest_candidates[0] if latest_candidates else None
        if candidate is None:
            failed_neg_pocs = [{
                "failed_reason": negative_generation.reason or "candidate source was empty",
                "negative_poc_source": "",
            }]
            retry_counts[skill_name] = retry_counts.get(skill_name, 0) + 1
            if retry_counts[skill_name] >= max_attempts:
                exhausted_skill_names.add(skill_name)
            continue

        if candidate.compile_result and not candidate.compile_result.success:
            failure_reason = (
                candidate.compile_result.stderr
                or candidate.compile_result.stdout
                or "negative candidate compilation failed"
            )
            failed_neg_pocs = [{
                "failed_reason": failure_reason,
                "negative_poc_source": _read_text(candidate.negative_poc_path),
            }]
            retry_counts[skill_name] = retry_counts.get(skill_name, 0) + 1
            if retry_counts[skill_name] >= max_attempts:
                exhausted_skill_names.add(skill_name)
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "negative_iteration": negative_iteration,
                "candidate_label": candidate.candidate_label,
                "status": "compile_failed",
                "error": failure_reason,
            })
            continue

        try:
            candidate_source = _read_text(candidate.negative_poc_path)
            negative_judge_results: List[NegativePocJudgeResult] = await asyncio.wait_for(
                judge_negative_poc(
                    NegativePocJudgeInput(
                        cve_id=cve_summary.cve_id,
                        cve_description=cve_summary.description,
                        positive_poc_source=patched_poc_source,
                        candidates=[candidate],
                        negative_poc_sources={
                            candidate.candidate_label: candidate_source,
                        },
                    )
                ),
                timeout=stage_timeout,
            )
        except TimeoutError:
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "iteration": iteration,
                "negative_iteration": negative_iteration,
                "status": "negative_judge_timeout",
                "error": f"negative PoC judge exceeded {stage_timeout} seconds",
            })
            return accumulated_negatives or None

        failed_labels, passed_notes, _ = resolve_failed_negatives(
            negative_judge_results,
            [candidate],
        )
        verdict = next(
            (item for item in negative_judge_results if item.candidate_label == candidate.candidate_label),
            None,
        )
        if candidate.candidate_label in failed_labels:
            failure_reason = verdict.failure_reason if verdict else "rejected by negative-poc judge"
            failed_neg_pocs = [{
                "failed_reason": failure_reason,
                "negative_poc_source": _read_text(candidate.negative_poc_path),
            }]
            retry_counts[skill_name] = retry_counts.get(skill_name, 0) + 1
            if retry_counts[skill_name] >= max_attempts:
                exhausted_skill_names.add(skill_name)
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "negative_iteration": negative_iteration,
                "candidate_label": candidate.candidate_label,
                "status": "judge_rejected",
                "attempt": retry_counts[skill_name],
                "error": failure_reason,
            })
            continue

        failed_neg_pocs = []
        retry_counts.pop(skill_name, None)
        accepted_skill_names.add(skill_name)
        for note in passed_notes:
            passed_negative_notes.append(note)
        accumulated_negatives = merge_passed(
            accumulated_negatives,
            [candidate],
            max_neg_poc,
        )
        state.history.append({
            "phase": "negative_poc_prepare",
            "label": label,
            "negative_iteration": negative_iteration,
            "candidate_label": candidate.candidate_label,
            "status": "judge_passed",
            "passed_count": len(accumulated_negatives),
            "max_neg_poc": max_neg_poc,
        })
        if negative_gate_satisfied(accumulated_negatives, max_neg_poc):
            state.history.append({
                "phase": "negative_poc_prepare",
                "label": label,
                "iteration": iteration,
                "negative_iteration": negative_iteration,
                "status": "judge_passed_threshold",
                "passed_count": len(accumulated_negatives),
                "max_neg_poc": max_neg_poc,
            })
            return accumulated_negatives

    state.history.append({
        "phase": "negative_poc_prepare",
        "label": label,
        "iteration": iteration,
        "status": "generation_budget_exhausted",
        "passed_count": len(accumulated_negatives),
        "max_neg_poc": max_neg_poc,
    })
    return accumulated_negatives or None


def _build_fallback_victim() -> MockEnvResult:
    """确定性 fallback:mock 失败时恢复原 compose 的 Flask victim 容器。

    原 victim(带 ngrep、监听 8000、在 poc2rule-net 上)由 docker-compose.yml 定义。
    用 compose 恢复它,而不是起一个手工 http.server stub,保证:
    - ngrep 可用(否则 capture 机制失效)
    - 端口/网络/镜像与默认分支完全一致
    后续 iteration 用 victim_port=8000 继续跑,即便该 PoC 是 FTP 类也会因协议不符而失败,
    这是接受的降级路径——保证 batch 不被卡死。
    """
    runtime = get_runtime_context()
    if not runtime.is_legacy:
        restored = restore_job_victim(runtime)
        if restored.success:
            return MockEnvResult(
                success=True,
                container_name=runtime.victim_container,
                image_name="poc2rule-victim",
                listen_port=8000,
                stub_kind="http_server",
                notes=["fallback_to_victim"],
            )
        return MockEnvResult(
            success=False,
            container_name=runtime.victim_container,
            failure_reason=restored.failure_reason,
            notes=["fallback_to_victim"],
        )

    project_root = Path(__file__).resolve().parent.parent.parent
    try:
        subprocess.run(["docker", "rm", "-f", "poc2rule-victim"], capture_output=True, text=True, timeout=30)
        proc = subprocess.run(
            ["docker", "compose", "up", "-d", "--no-deps", "victim"],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=str(project_root),
        )
    except Exception as exc:
        return MockEnvResult(
            success=False,
            container_name="poc2rule-victim",
            failure_reason=f"fallback victim restore failed: {exc}",
            notes=["fallback_to_victim"],
        )
    if proc.returncode != 0:
        return MockEnvResult(
            success=False,
            container_name="poc2rule-victim",
            failure_reason=f"fallback victim restore failed: {(proc.stderr or proc.stdout)[-1000:]}",
            notes=["fallback_to_victim"],
        )
    return MockEnvResult(
        success=True,
        container_name="poc2rule-victim",
        image_name="poc2rule-victim",
        listen_port=8000,
        stub_kind="http_server",
        notes=["fallback_to_victim"],
    )


async def _build_environment_for_poc(
    state: WorkflowState,
    cve_id: str,
    label: str,
    poc_source: str,
    refine_hint: PocExecutionPlan,
    repair_feedback: str = "",
    repair_context: dict[str, Any] | None = None,
) -> MockEnvResult | None:
    """构造 MockEnvInput 并调用 mock-builder,复验输出容器名。"""
    payload = MockEnvInput(
        cve_id=cve_id,
        cve_description=state.cve_summary.description,
        poc_source=poc_source,
        poc_label=label,
        required_service_port=refine_hint.suggested_service_port or 8000,
        # vulnerability_intel=state.vulnerability_intel,  # websearch MCP 未接入主流程,暂禁用
        interaction_timeout_seconds=settings.mock_interaction_timeout,
        max_iterations=settings.mock_max_iterations,
        suggested_environment_setup=refine_hint.suggested_environment_setup,
        suggested_environment_expectation=refine_hint.suggested_environment_expectation,
        vulnerability_document=state.vulnerability_document,
        repair_feedback=repair_feedback,
        repair_context=repair_context or {},
    )
    mock_result = await build_mock_environment(payload)
    runtime = get_runtime_context()
    if mock_result.success and mock_result.container_name != runtime.victim_container:
        mock_result.success = False
        mock_result.failure_reason = (
            f"mock container_name must be {runtime.victim_container}"
        )
    return mock_result


async def _try_build_environment_for_poc(
    state: WorkflowState,
    cve_id: str,
    label: str,
    poc_source: str,
    refine_hint: PocExecutionPlan,
    repair_feedback: str = "",
    repair_context: dict[str, Any] | None = None,
) -> MockEnvResult:
    """Run mock build/judge and convert uncaught failures into normal results."""
    try:
        return await _build_environment_for_poc(
            state,
            cve_id,
            label,
            poc_source=poc_source,
            refine_hint=refine_hint,
            repair_feedback=repair_feedback,
            repair_context=repair_context,
        )
    except Exception as exc:
        failure_reason = (
            f"mock environment build raised {type(exc).__name__}: {exc}"
        )
        log_stage(
            "mock_build",
            "error",
            {"cve_id": cve_id, "poc_label": label},
            error=failure_reason,
        )
        return MockEnvResult(
            success=False,
            container_name="poc2rule-victim",
            failure_reason=failure_reason,
            notes=["mock_build_exception"],
        )


def _build_poc_inputs(
    cve_id: str,
    poc_paths: list[str] | None,
    vuln_doc_path: str = "",
) -> list[tuple[ExploitCandidate, str]]:
    if poc_paths:
        inputs = []
        for path in poc_paths:
            poc_candidate = ExploitCandidate(
                cve_id=cve_id,
                path=path,
                source="manual",
            )
            source = Path(path).read_text(encoding="utf-8", errors="ignore")
            inputs.append((poc_candidate, source))
        return inputs

    if vuln_doc_path:
        document_source = Path(vuln_doc_path).read_text(
            encoding="utf-8",
            errors="ignore",
        )
        return [
            (
                ExploitCandidate(
                    cve_id=cve_id,
                    path=vuln_doc_path,
                    source="vulnerability_document",
                ),
                document_source,
            )
        ]

    if not cve_id:
        return []
    poc_candidates = search_exploitdb(cve_id)
    if not poc_candidates:
        return []
    result = []
    for poc_candidate in poc_candidates:
        if not poc_candidate.path:
            continue
        source = read_poc_file(poc_candidate.path)
        result.append((poc_candidate, source))
    return result


def _document_case_id(analysis, doc_text: str) -> str:
    explicit = " ".join(
        (
            analysis.title,
            analysis.product,
            analysis.component,
            analysis.overview.summary,
        )
    )
    digest = hashlib.sha256(
        f"{explicit}\n{doc_text[:4000]}".encode("utf-8")
    ).hexdigest()[:12].upper()
    return f"DOC-{digest}"


def _document_parser_poc_source(poc_paths: list[str] | None) -> str:
    chunks = []
    for path in poc_paths or []:
        chunks.append(
            Path(path).read_text(encoding="utf-8", errors="ignore")[:8000]
        )
    return "\n\n".join(chunks)

def _rule_gen_context(prepared_pocs: list[PreparedPoc]) -> list[RuleGenPocContext]:
    return [
        RuleGenPocContext(
            label=poc.label,
            path=poc.runtime_path,
            source=_prepared_positive_source(poc),
            execution_plan=poc.execution_plan,
        )
        for poc in prepared_pocs
    ]


def _rule_judge_context(prepared_pocs: list[PreparedPoc]) -> list[RuleJudgePocContext]:
    return [
        RuleJudgePocContext(
            label=poc.label,
            path=poc.runtime_path,
            execution_plan=poc.execution_plan,
            positive_captured_payload=poc.victim_capture_result.payload_excerpt if poc.victim_capture_result else "",
            negative_captured_payload=(poc.negative_candidates[0].victim_capture_result.payload_excerpt if poc.negative_candidates and poc.negative_candidates[0].victim_capture_result else ""),
            source_excerpt=_prepared_positive_source(poc)[:4000],
            negative_source_excerpt=_prepared_negative_source(poc)[:4000],
        )
        for poc in prepared_pocs
    ]


def _generalize_missed_positives(
    rule_text: str,
    validation_results: list[tuple[PreparedPoc, ValidationResult]],
) -> dict[str, str]:
    """对已执行但未告警的正样本做确定性 generalization 回放,返回 {label: 诊断文本}。

    diagnosis 与 minimal_firing_rule 之后随 _rule_validation_feedback 回流 rule_gen,
    供其精确放宽约束,而不是让 LLM 自己反复调用 generalize 工具。
    """
    out: dict[str, str] = {}
    for prepared_poc, result in validation_results:
        # 只处理真实漏报:poc 已执行但无告警。runtime-failed 的正样本跳过。
        if not (result.poc_executed and not result.alert_detected):
            continue
        try:
            gen = generalize_rule_for_positive_poc(
                rule_text=rule_text,
                poc_runtime_path=prepared_poc.runtime_path,
                execution_plan=prepared_poc.execution_plan,
                approved_command=prepared_poc.approved_command,
            )
        except (JobCancelled, InfrastructureUnavailable):
            raise
        except Exception as exc:
            out[prepared_poc.label] = (
                "generalization replay failed: "
                f"{type(exc).__name__}: {exc}"
            )
            continue
        if isinstance(gen, str):
            out[prepared_poc.label] = f"generalization replay failed: {gen}"
            continue
        out[prepared_poc.label] = (
            f"original rule: {gen.original_rule}\n"
            f"diagnosis: {gen.diagnosis or 'none'}\n"
            f"minimal_firing_rule: {gen.minimal_firing_rule or 'none'}\n"
        )
    return out


def _rule_validation_feedback(cases: list[RuleValidationCaseResult]) -> str:
    missed = [
        case for case in cases
        if case.kind == "positive" and not case.alert_detected
    ]
    variant_missed = [
        case for case in cases
        if case.kind == "positive_variant" and not case.success
    ]
    false_positives = [case for case in cases if case.kind == "negative" and case.alert_detected]
    runtime_failed = [case for case in cases if not case.poc_executed]
    feedback: list[str] = []
    diff_cases = [case for case in variant_missed + false_positives if case.source_diff]
    diff_budget = _RULE_FEEDBACK_TOTAL_DIFF_LIMIT
    per_case_diff_budget = (
        max(1_000, diff_budget // len(diff_cases)) if diff_cases else 0
    )

    def append_diff(case: RuleValidationCaseResult) -> None:
        nonlocal diff_budget
        if not case.source_diff:
            feedback.append("source_diff: unavailable")
            return
        allowance = min(per_case_diff_budget, diff_budget)
        if allowance <= 0:
            feedback.append("source_diff: omitted after feedback diff budget was exhausted")
            return
        rendered = _preview_text(case.source_diff, allowance)
        diff_budget -= min(len(rendered), diff_budget)
        feedback.append(f"source_diff:\n{rendered}")

    for case in missed:
        msg = (
            "[POSITIVE_MISS]\n"
            "The planner-compiled rule set executed successfully on this positive "
            "PoC but no rule alerted. This is an under-matching failure."
        )
        if case.failure_reason:
            msg += f"\ngeneralization_diagnosis:\n{case.failure_reason}"
        feedback.append(msg)
    for case in variant_missed:
        msg = (
            "[SEMANTIC_VARIANT_MISS]\n"
            f"mutation_spec: {case.mutation_spec_id or '(unknown)'}\n"
            "The variant executed successfully and was already accepted as a "
            "semantic-equivalent positive PoC, but the planner-compiled rule "
            "set did not alert on it."
        )
        if case.note:
            msg += f"\nmutation_feedback:\n{case.note.strip()}"
        feedback.append(msg)
        append_diff(case)
    for case in false_positives:
        msg = (
            "[NEGATIVE_FALSE_POSITIVE]\n"
            "The negative PoC executed successfully but at least one planner-compiled "
            "rule alerted when no alert was expected. This is an over-matching failure."
        )
        if case.note:
            msg += f"\nnegative_feedback:\n{case.note.strip()}"
        feedback.append(msg)
        append_diff(case)
    for case in runtime_failed:
        feedback.append(
            "[CASE_RUNTIME_FAILURE]\n"
            f"kind: {case.kind}\n"
            f"detail: {case.failure_reason or '(no runtime detail)'}"
        )
    return "\n\n".join(feedback)


async def run_workflow(
    cve_id: str = "",
    poc_paths: list[str] | None = None,
    vuln_doc_path: str = "",
    enable_llm_judge: bool = False,
    cancel_check=None,
) -> WorkflowState:
    _check_cancel(cancel_check)
    state = WorkflowState(cve_id=cve_id)
    runtime = get_runtime_context()
    if runtime.is_legacy:
        restored = _build_fallback_victim()
        if not restored.success:
            raise InfrastructureUnavailable(
                restored.failure_reason or "failed to restore default legacy victim",
                stage="victim_restore_failed",
            )
        state.victim_port = restored.listen_port
        state.history.append({
            "phase": "victim_restore",
            "status": "succeeded",
            "port": restored.listen_port,
        })

    if vuln_doc_path:
        doc_text = Path(vuln_doc_path).read_text(
            encoding="utf-8",
            errors="ignore",
        )
        if not doc_text.strip():
            state.history.append({
                "phase": "vuln_doc_parse",
                "status": "empty_document",
                "error": f"vulnerability document is empty: {vuln_doc_path}",
            })
            return state
        parser_input_files = [vuln_doc_path, *(poc_paths or [])]
        analysis = await parse_vulnerability_document(
            VulnDocParserInput(
                doc_text=doc_text,
                poc_source=_document_parser_poc_source(poc_paths),
                vuln_id_hint=cve_id,
                input_files=parser_input_files,
            )
        )
        state.vulnerability_document = analysis
        analysis_path = (
            get_runtime_context().artifact_root
            / "vulnerability_document.json"
        )
        _write_text(
            str(analysis_path),
            analysis.model_dump_json(indent=2),
        )
        if not any(
            (
                analysis.title,
                analysis.product,
                analysis.overview.summary,
                analysis.cve_style_description,
            )
        ):
            state.history.append({
                "phase": "vuln_doc_parse",
                "status": "parse_failed",
                "error": "vulnerability document parser returned no usable content",
            })
            return state
        if not cve_id:
            cve_id = _document_case_id(analysis, doc_text)
            state.cve_id = cve_id
        description = (
            analysis.cve_style_description
            or analysis.overview.summary
            or analysis.title
            or doc_text[:2000]
        )
        state.cve_summary = CVESummary(
            cve_id=cve_id,
            description=description,
            source="vulnerability_document",
        )
        state.history.append({
            "phase": "vuln_doc_parse",
            "status": "succeeded",
            "case_id": cve_id,
            "document_path": vuln_doc_path,
            "structured_path": str(analysis_path),
        })
    else:
        if not cve_id:
            state.history.append({
                "phase": "cve_lookup",
                "status": "missing_identifier",
                "error": "cve_id or vuln_doc_path is required",
            })
            return state
        cvelist_schema, cvelist_cves = resolve_cvelist_paths(ROOT_DIR)
        cve_parse = CVEParser(
            str(cvelist_schema),
            str(cvelist_cves),
        )
        search_result = cve_parse.search_cve(cve_id=cve_id)
        if "error" in search_result:
            log_stage(
                "planner_complete",
                "error",
                input_data=cve_id,
                error=f"cve lookup failed: {search_result['error']}",
            )
            return state
        state.cve_summary = CVESummary(
            cve_id=cve_id,
            description=search_result.get("description", ""),
        )

    poc_inputs = _build_poc_inputs(
        cve_id,
        poc_paths or None,
        vuln_doc_path=vuln_doc_path,
    )
    if not poc_inputs:
        log_stage("planner_complete", "error", input_data=None, output_data=None, error="poc search failed")
        return state

    prepared_pocs, last_unsupported = await _prepare_poc_candidates(
        state=state,
        cve_summary=state.cve_summary,
        poc_inputs=poc_inputs,
        cancel_check=cancel_check,
    )
    state.prepared_pocs.extend(prepared_pocs)

    if not state.prepared_pocs:
        if last_unsupported is not None:
            raise last_unsupported
        log_stage(
            "planner_complete",
            "error",
            state.model_dump(),
            error=f"all {len(poc_inputs)} PoC candidates failed preparation",
        )
        return state

    previous_rule_error = ""
    previous_validation_feedback = ""
    previous_judge_feedback = ""
    previous_rule_text = ""
    few_shot_examples = (
        query_similar_cve_rule_pairs(
            state.cve_summary.description,
            exclude_cve_ids={
                state.cve_summary.cve_id.upper(),
                *(value.upper() for value in settings.ttp_few_shot_exclude_cves),
            },
        )
        if settings.use_ttp_few_shot
        else ""
    )

    for iteration in range(1, settings.max_iterations + 1):
        _check_cancel(cancel_check)
        restart_result = restart_suricata_container()
        if not restart_result.success:
            previous_rule_error = restart_result.stderr or restart_result.stdout
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "suricata_restart_failed", "error": previous_rule_error})
            continue

        state.iteration_count = iteration
        log_stage("planner_rule_iteration_start", "ok", {"iteration": iteration, "cve_id": cve_id, "poc_count": len(state.prepared_pocs)})

        state.suricata_rule = await generate_rule(
            RuleGenInput(
                cve_id=cve_id,
                cve_description=state.cve_summary.description,
                pocs=_rule_gen_context(state.prepared_pocs),
                compile_error=previous_rule_error,
                validation_feedback=previous_validation_feedback,
                judge_feedback=previous_judge_feedback,
                few_shot_examples=few_shot_examples,
                vulnerability_intel=state.vulnerability_intel,
                vulnerability_document=state.vulnerability_document,
                previous_rule_text=previous_rule_text,
            )
        )
        # Sanity check: LLM sometimes returns an empty rule list when facing
        # prior validation failures. Skip compile/validation and feed an explicit
        # "no rule produced" message back so the next iteration tries again.
        generated_rules = state.suricata_rule.rules if state.suricata_rule else []
        if not any(rule.strip() for rule in generated_rules):
            previous_rule_error = "previous generate_rule returned no rules; you MUST output at least one non-empty Suricata rule"
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "empty_rule_generated", "error": previous_rule_error})
            log_stage("rule_gen", "error", error=f"empty rule list returned at iter={iteration}; retrying")
            previous_rule_text = ""
            previous_validation_feedback = ""
            continue
        previous_rule_error = ""

        # --- Pre-validate every rule before handing it to the compiler ---
        # The LLM no longer calls prevalidate_rule itself; the planner owns
        # this gate so a malformed rule can never reach Suricata.  When a
        # rule fails (unknown keyword, unescaped ';', etc.) we collect the
        # defect_lines, inject them as compile_error, and force the next
        # iteration to repair — without wasting a compile/Docker round-trip.
        pre_results = prevalidate_batch([r for r in generated_rules if r.strip()])
        failed = [r for r in pre_results if not r.pass_]
        if failed:
            defect_lines = []
            for r in failed:
                defect_lines.append(f"--- rule (original): ---\n{r.original}")
                defect_lines.extend(r.defects)
            previous_rule_error = (
                "pre-validation failed for "
                + str(len(failed))
                + " of "
                + str(len(pre_results))
                + " rule(s).  Fix each issue below and re-submit ALL rules.\n"
                + "\n".join(defect_lines)
            )
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "prevalidate_failed", "error": previous_rule_error})
            log_stage("rule_gen", "error", error=f"prevalidate failed for {len(failed)}/{len(pre_results)} rules at iter={iteration}")
            previous_rule_text = ""
            previous_validation_feedback = ""
            continue

        # All rules passed pre-validation: use the planner-rewritten forms
        # (sticky-buffer-first, deduplicated) verbatim as the rule text, then
        # force deterministic sids so per-rule alert attribution is possible.
        referenced_rules = [
            _bind_rule_cve_reference(result.rewritten, cve_id)
            for result in pre_results
        ]
        rules_with_sids = _assign_rule_sids(referenced_rules)
        rule_text = _commit_final_rules(state, rules_with_sids)
        previous_rule_text = rule_text

        state.rule_compile_result = compile_suricata_rule(rule_text)
        if not state.rule_compile_result.success:
            previous_rule_error = state.rule_compile_result.stderr
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "rule_compile_failed", "error": previous_rule_error})
            previous_rule_text = ""
            previous_validation_feedback = ""
            continue
        previous_rule_error = ""
        previous_validation_feedback = ""

        reload_result = reload_rules()
        if not reload_result.success:
            previous_rule_error = reload_result.stderr or reload_result.stdout
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "suricata_reload_failed", "error": previous_rule_error})
            continue

        validation_results: list[tuple[PreparedPoc, ValidationResult]] = []
        validation_case_results: list[RuleValidationCaseResult] = []
        semantic_variant_sessions: list[SemanticVariantReplaySession] = []
        non_rule_variant_failures: list[str] = []
        per_poc_alert_sids: dict[str, list[int]] = {}   # positive label -> sids that fired
        per_neg_alert_sids: dict[str, list[int]] = {}   # "poc:label"  -> sids that fired
        for prepared_poc in state.prepared_pocs:
            eve_log_offset = get_eve_log_offset()
            execution_result = run_poc_in_attacker(prepared_poc.runtime_path, prepared_poc.execution_plan, prepared_poc.approved_command)
            prepared_poc.validation_result = execution_result
            if not execution_result.poc_executed:
                validation_results.append((prepared_poc, execution_result))
                validation_case_results.append(_case_result(prepared_poc.label, "positive", execution_result, False))
                session, _, failures = _replay_semantic_variants(
                    rule_text=rule_text,
                    cve_id=cve_id,
                    prepared_poc=prepared_poc,
                    control_validation=execution_result,
                    iteration=iteration,
                    state=state,
                )
                semantic_variant_sessions.append(session)
                non_rule_variant_failures.extend(failures)
                state.history.append({"phase": "rule_gen", "iteration": iteration, "label": prepared_poc.label, "status": "prepared_poc_runtime_failed", "error": execution_result.stderr or execution_result.stdout})
                continue

            validation_result = validate_rule_set_from_attacker(
                rule_text,
                execution_result,
                eve_log_offset,
                expected_cve_id=cve_id,
            )
            prepared_poc.validation_result = validation_result
            validation_results.append((prepared_poc, validation_result))
            per_poc_alert_sids[prepared_poc.label] = validation_result.alert_sids
            validation_case_results.append(_case_result(prepared_poc.label, "positive", validation_result, validation_result.alert_detected))
            session, variant_cases, failures = _replay_semantic_variants(
                rule_text=rule_text,
                cve_id=cve_id,
                prepared_poc=prepared_poc,
                control_validation=validation_result,
                iteration=iteration,
                state=state,
            )
            semantic_variant_sessions.append(session)
            validation_case_results.extend(variant_cases)
            non_rule_variant_failures.extend(failures)
            if not validation_result.success:
                state.history.append({"phase": "rule_gen", "iteration": iteration, "label": prepared_poc.label, "status": "validation_failed", "error": validation_result.failure_reason or validation_result.alert_log_excerpt or validation_result.stderr})
            else:
                state.history.append({"phase": "rule_gen", "iteration": iteration, "label": prepared_poc.label, "status": "validation_passed", "alert_log_excerpt": validation_result.alert_log_excerpt[:500]})

            for negative_candidate in prepared_poc.negative_candidates:
                negative_offset = get_eve_log_offset()
                negative_execution = run_poc_in_attacker(negative_candidate.negative_poc_path, prepared_poc.execution_plan, prepared_poc.approved_command)
                negative_candidate.validation_result = negative_execution
                case_label = f"{prepared_poc.label}:{negative_candidate.candidate_label}"
                if not negative_execution.poc_executed:
                    validation_case_results.append(_case_result(case_label, "negative", negative_execution, False, note=negative_candidate.deweaponization_note))
                    state.history.append({"phase": "rule_gen", "iteration": iteration, "label": case_label, "status": "negative_poc_runtime_failed", "error": negative_execution.stderr or negative_execution.stdout})
                    continue

                negative_validation = validate_rule_set_from_attacker(
                    rule_text,
                    negative_execution,
                    negative_offset,
                    expect_hit=False,
                    expected_cve_id=cve_id,
                )
                negative_candidate.validation_result = negative_validation
                per_neg_alert_sids[case_label] = negative_validation.alert_sids
                negative_case = _case_result(case_label, "negative", negative_validation, negative_validation.success, note=negative_candidate.deweaponization_note)
                if not negative_validation.success:
                    negative_case.source_diff = _source_diff_from_positive(
                        prepared_poc,
                        negative_candidate.negative_poc_path,
                        changed_role="negative_poc",
                    )
                validation_case_results.append(negative_case)
                if negative_validation.success:
                    state.history.append({"phase": "rule_gen", "iteration": iteration, "label": case_label, "status": "negative_validation_passed"})
                else:
                    state.history.append({"phase": "rule_gen", "iteration": iteration, "label": case_label, "status": "negative_false_positive", "alert_log_excerpt": negative_validation.alert_log_excerpt[:500]})

        state.rule_validation_cases = validation_case_results
        state.semantic_variant_sessions = semantic_variant_sessions
        rule_sha256 = hashlib.sha256(rule_text.encode("utf-8")).hexdigest()
        state.validated_rule_sha256 = rule_sha256
        state.rule_validation_snapshots.append(
            RuleValidationSnapshot(
                iteration=iteration,
                rule_text=rule_text,
                rule_sha256=rule_sha256,
                expected_cve_id=cve_id,
                validation_cases=validation_case_results,
                semantic_variant_sessions=semantic_variant_sessions,
                compile_result=state.rule_compile_result,
                environment_fingerprint=get_environment_fingerprint(),
            )
        )
        positives_passed = all(case.kind != "positive" or case.alert_detected for case in validation_case_results)
        variants_passed = all(
            session.session_complete and session.all_variants_passed
            for session in semantic_variant_sessions
        )
        negatives_passed = all(case.kind != "negative" or (case.poc_executed and not case.alert_detected) for case in validation_case_results)
        all_detected = (
            len([case for case in validation_case_results if case.kind == "positive"])
            == len(state.prepared_pocs)
            and positives_passed
            and variants_passed
            and negatives_passed
        )

        # Per-rule survivor selection: keep only rules that fired on >=1 positive
        # PoC and never on any negative PoC. Applied to the final submission on
        # every exit; if everything is eliminated, keep the original set and let
        # the failure feedback path drive the next iteration.
        surviving_rules, eliminated_sids = _select_surviving_rules(rules_with_sids, per_poc_alert_sids, per_neg_alert_sids)
        if eliminated_sids and surviving_rules:
            state.history.append({
                "phase": "rule_gen",
                "iteration": iteration,
                "status": "rules_filter_candidates",
                "eliminated": {
                    str(sid): reason for sid, reason in eliminated_sids.items()
                },
                "surviving": len(surviving_rules),
                "applied": False,
                "reason": "post-validation filtering requires revalidation",
            })
            log_stage(
                "rule_gen",
                "ok",
                {
                    "iteration": iteration,
                    "eliminated_sids": sorted(eliminated_sids),
                    "surviving": len(surviving_rules),
                    "applied": False,
                },
            )
        elif eliminated_sids:
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "rules_all_eliminated", "eliminated": {str(sid): reason for sid, reason in eliminated_sids.items()}})

        if not all_detected and non_rule_variant_failures:
            reason = "; ".join(non_rule_variant_failures)
            state.history.append({
                "phase": "semantic_variant_replay",
                "iteration": iteration,
                "status": "session_incomplete",
                "error": reason,
            })
            log_stage(
                "semantic_variant_replay",
                "error",
                {"iteration": iteration, "failures": non_rule_variant_failures},
                error=reason,
            )
            return state

        if not all_detected and settings.max_iterations!=iteration:
            gen_by_label = (
                _generalize_missed_positives(rule_text, validation_results)
                if settings.use_missed_positive_generalization
                else {}
            )
            for case in validation_case_results:
                if case.kind == "positive" and not case.alert_detected and case.label in gen_by_label:
                    case.failure_reason = gen_by_label[case.label]
            previous_validation_feedback = _rule_validation_feedback(validation_case_results) or "positive/negative validation did not pass"
            # Feed back the actual rule that missed so the next rule-gen iteration can
            # apply the planner-computed diagnosis to it.
            previous_rule_text = rule_text
            continue

        previous_validation_feedback = ""
        previous_rule_text = rule_text

        if enable_llm_judge:
            state.rule_judge_result = await judge_rule(
                RuleJudgeInput(
                    cve_id=cve_id,
                    cve_description=state.cve_summary.description,
                    pocs=_rule_judge_context(state.prepared_pocs),
                    rules=state.suricata_rule.rules,
                    compile_error=previous_rule_error,
                    validation_results=validation_case_results,
                    vulnerability_document=state.vulnerability_document,
                )
            )
            if not state.rule_judge_result.passes_threshold:
                previous_judge_feedback = state.rule_judge_result.feedback or "; ".join(state.rule_judge_result.defects)
                state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "rule_judge_failed", "score": state.rule_judge_result.overall_score, "error": previous_judge_feedback})
                log_stage("rule_judge", "error", error=f"rule judge failed [iter={iteration}][score={state.rule_judge_result.overall_score}]: {previous_judge_feedback[:300]}")
                continue
            state.history.append({"phase": "rule_gen", "iteration": iteration, "status": "rule_judge_passed", "score": state.rule_judge_result.overall_score})

        success = workflow_succeeded(
            state,
            require_negative=settings.use_negative_pocs,
        )
        log_stage(
            "planner_complete",
            "ok" if success else "error",
            state.model_dump(),
            error=(
                workflow_failure_reason(
                    state,
                    require_negative=settings.use_negative_pocs,
                )
                if not success
                else None
            ),
        )
        return state

    log_stage("planner_complete", "error", state.model_dump(), error="max rule iterations reached")
    return state
