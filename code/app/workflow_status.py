from __future__ import annotations

import hashlib
from typing import Any


def _read(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(key, default)
    return getattr(value, key, default)


def workflow_succeeded(value: Any, *, require_negative: bool = True) -> bool:
    """Return whether a workflow produced a compiled, validated rule set.

    ``value`` may be a ``WorkflowState`` or the serialized workflow summary.
    The check intentionally does not use the process return code: the workflow
    can return early without producing artifacts while the Python process still
    exits successfully.
    """
    prepared_pocs = _read(value, "prepared_pocs", [])
    rules = _read(value, "rules", None)
    if rules is None:
        suricata_rule = _read(value, "suricata_rule")
        rules = _read(suricata_rule, "rules", []) if suricata_rule else []

    compile_result = _read(value, "rule_compile_result")
    validation_cases = _read(value, "rule_validation_cases", [])
    if not prepared_pocs or not rules or not compile_result:
        return False
    if not all(
        _read(poc, "semantic_variant_preparation_complete", True) is True
        for poc in prepared_pocs
    ):
        return False
    validated_rule_sha256 = str(
        _read(value, "validated_rule_sha256", "") or ""
    )
    if validated_rule_sha256:
        current_rule_sha256 = hashlib.sha256(
            "\n".join(str(rule) for rule in rules).encode("utf-8")
        ).hexdigest()
        if current_rule_sha256 != validated_rule_sha256:
            return False
    if _read(compile_result, "success", False) is not True:
        return False
    rule_judge_result = _read(value, "rule_judge_result")
    if (
        rule_judge_result is not None
        and _read(rule_judge_result, "passes_threshold", False) is not True
    ):
        return False
    if not validation_cases:
        return False
    if not all(_read(case, "success", False) is True for case in validation_cases):
        return False
    variant_sessions = _read(value, "semantic_variant_sessions", []) or []
    if not all(
        _read(session, "session_complete", False) is True
        and _read(session, "all_variants_passed", False) is True
        for session in variant_sessions
    ):
        return False
    positive_count = sum(
        1 for case in validation_cases if _read(case, "kind") == "positive"
    )
    has_negative = any(
        _read(case, "kind") == "negative" for case in validation_cases
    )
    if positive_count < len(prepared_pocs):
        return False
    return has_negative if require_negative else True


def _sids_text(*groups: Any) -> str:
    sids: list[int] = []
    for group in groups:
        for sid in group or []:
            if isinstance(sid, int) and sid not in sids:
                sids.append(sid)
    return ", ".join(str(sid) for sid in sids)


def _latest_validation_snapshot(value: Any) -> Any:
    snapshots = _read(value, "rule_validation_snapshots", []) or []
    return snapshots[-1] if snapshots else None


def _has_terminal_validation_artifacts(value: Any) -> bool:
    """Return whether validation reached a state tied to a concrete rule set."""

    snapshot = _latest_validation_snapshot(value)
    return bool(
        _read(value, "rule_validation_cases", [])
        or snapshot
        or (
            _read(value, "rule_compile_result") is not None
            and _read(value, "rules", None)
        )
    )


def _final_validation_failure_reasons(
    value: Any,
    *,
    require_negative: bool,
) -> list[str]:
    """Build failure reasons from the final rule state, not older iterations."""

    reasons: list[str] = []
    snapshot = _latest_validation_snapshot(value)
    compile_result = _read(value, "rule_compile_result")
    if compile_result is None and snapshot is not None:
        compile_result = _read(snapshot, "compile_result")
    if compile_result is not None and _read(compile_result, "success", False) is not True:
        detail = str(
            _read(compile_result, "stderr", "")
            or _read(compile_result, "stdout", "")
            or ""
        ).strip()
        reasons.append("rule compilation failed" + (f": {detail[:300]}" if detail else ""))

    rules = _read(value, "rules", None)
    if rules is None:
        suricata_rule = _read(value, "suricata_rule")
        rules = _read(suricata_rule, "rules", []) if suricata_rule else []
    if not rules:
        reasons.append("no rule set was produced")

    validated_rule_sha256 = str(_read(value, "validated_rule_sha256", "") or "")
    if not validated_rule_sha256 and snapshot is not None:
        validated_rule_sha256 = str(_read(snapshot, "rule_sha256", "") or "")
    if validated_rule_sha256 and rules:
        current_rule_sha256 = hashlib.sha256(
            "\n".join(str(rule) for rule in rules).encode("utf-8")
        ).hexdigest()
        if current_rule_sha256 != validated_rule_sha256:
            reasons.append("final rule set differs from the validated rule set")

    cases = _read(value, "rule_validation_cases", []) or []
    if not cases and snapshot is not None:
        cases = _read(snapshot, "validation_cases", []) or []
    for case in cases:
        if _read(case, "success", False) is True:
            continue
        kind = str(_read(case, "kind", "") or "")
        label = str(_read(case, "label", "") or "(unlabeled)")
        executed = _read(case, "poc_executed", False) is True
        alert_detected = _read(case, "alert_detected", False) is True
        detail = str(_read(case, "failure_reason", "") or "").strip()

        if kind == "positive":
            if not executed:
                reason = f"positive PoC {label} did not execute"
            else:
                reason = f"missed positive PoC {label}"
            if detail and not executed:
                reason += f": {detail[:300]}"
            reasons.append(reason)
        elif kind == "positive_variant":
            spec_id = str(
                _read(case, "mutation_spec_id", "") or label
            )
            target_sid = _read(case, "target_sid")
            reason = f"semantic variant {spec_id} did not trigger"
            reason += f" control SID {target_sid}" if target_sid is not None else " its control rule"
            if detail:
                reason += f": {detail[:300]}"
            reasons.append(reason)
        elif kind == "negative":
            if not executed:
                reason = f"negative PoC {label} did not execute"
                if detail:
                    reason += f": {detail[:300]}"
                reasons.append(reason)
            elif alert_detected:
                matched = _sids_text(
                    _read(case, "own_alert_sids", []),
                    _read(case, "cross_alert_sids", []),
                )
                reason = f"false positive on negative PoC {label}"
                if matched:
                    reason += f" (matched SID {matched})"
                reasons.append(reason)
            elif detail:
                reasons.append(f"negative PoC {label} validation failed: {detail[:300]}")

    has_variant_failure_case = any(
        str(_read(case, "kind", "") or "") == "positive_variant"
        and _read(case, "success", False) is not True
        for case in cases
    )
    sessions = _read(value, "semantic_variant_sessions", None)
    if sessions is None and snapshot is not None:
        sessions = _read(snapshot, "semantic_variant_sessions", []) or []
    for session in sessions or []:
        complete = _read(session, "session_complete", False) is True
        all_passed = _read(session, "all_variants_passed", False) is True
        if complete and all_passed:
            continue
        label = str(_read(session, "positive_label", "") or "(unlabeled)")
        detail = str(
            _read(session, "failure_reason", "")
            or _read(session, "control_failure_reason", "")
            or ""
        ).strip()
        if not complete:
            reason = f"semantic variant session for {label} was incomplete"
            if detail:
                reason += f": {detail[:300]}"
            reasons.append(reason)
        elif not has_variant_failure_case:
            reason = f"semantic variant replay for {label} failed"
            if detail:
                reason += f": {detail[:300]}"
            reasons.append(reason)

    positive_count = sum(
        1 for case in cases if str(_read(case, "kind", "") or "") == "positive"
    )
    prepared_pocs = _read(value, "prepared_pocs", []) or []
    if prepared_pocs and positive_count < len(prepared_pocs):
        reasons.append(
            f"only {positive_count} of {len(prepared_pocs)} prepared positive PoCs were validated"
        )

    has_negative = any(
        str(_read(case, "kind", "") or "") == "negative"
        for case in cases
    )
    if require_negative and prepared_pocs and not has_negative:
        reasons.append("negative PoC validation was not performed")

    rule_judge_result = _read(value, "rule_judge_result")
    if (
        rule_judge_result is not None
        and _read(rule_judge_result, "passes_threshold", False) is not True
    ):
        feedback = str(_read(rule_judge_result, "feedback", "") or "").strip()
        reasons.append(
            "rule judge rejected the final rule set"
            + (f": {feedback[:300]}" if feedback else "")
        )

    unique: list[str] = []
    for reason in reasons:
        if reason and reason not in unique:
            unique.append(reason)
    return unique


def workflow_failure_reason(value: Any, *, require_negative: bool = True) -> str:
    """Return a concise failure reason for a workflow state or summary."""
    if workflow_succeeded(value, require_negative=require_negative):
        return ""

    if _has_terminal_validation_artifacts(value):
        final_reasons = _final_validation_failure_reasons(
            value,
            require_negative=require_negative,
        )
        if final_reasons:
            return "; ".join(final_reasons)

    explicit = str(_read(value, "workflow_failure_reason", "") or "").strip()
    if explicit:
        return explicit

    for item in reversed(_read(value, "history", []) or []):
        error = str(_read(item, "error", "") or "").strip()
        if not error:
            continue
        phase = str(_read(item, "phase", "") or "workflow").strip()
        status = str(_read(item, "status", "") or "failed").strip()
        reason = f"{phase}: {status}"
        reason += f" - {error[:500]}"
        return reason
    return "workflow completed without a compiled and validated rule set"
