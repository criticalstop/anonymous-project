"""Suricata replay + eve.json sid extraction for rule generalization.

Takes a rule that failed to alert on a positive PoC, loads every generalized
variant (each with a distinct sid) into the running Suricata container as one
batch, replays the PoC once, and reads back which sids fired. From that it
derives, per match group, the strictest constraint that still allowed a hit so
the rule-gen LLM can reconcile the original rule.

Reuses:
- ``app/tools/suricata_compiler.compile_suricata_rule`` (writes generated.rules
  and compile-checks),
- ``app/tools.suricata_compiler.reload_rules`` / ``flush_suricata_logs`` (in-process
  ruleset swap and eve.json rebuild so offsets are fresh),
- ``app/tools/docker_runner.run_poc_in_attacker`` / ``get_eve_log_offset`` /
  ``_alert_seen_in_eve``.
"""

from __future__ import annotations

import json
import shutil

from app.logging_utils import log_stage
from app.models import (
    PocExecutionPlan,
    RuleGeneralizationCase,
    RuleGeneralizationResult,
)
from app.tools.docker_runner import _alert_seen_in_eve, get_eve_log_offset, run_poc_in_attacker
from app.runtime_context import get_runtime_context
from app.tools.rule_generalize import (
    MatchGroup,
    GeneralizationVariant,
    enumerate_generalization_variants,
    parse_match_groups,
    _narrows_scope,
)
from app.tools.suricata_compiler import (
    clear_suricata_logs_in_container,
    compile_suricata_rule,
    flush_suricata_logs,
    reload_rules,
)


def _read_fired_sids(start_offset: int) -> set[int]:
    """Return the set of alert signature ids in eve.json after `start_offset`."""
    # Flush Suricata's buffered eve.json writes before reading, so the replay's
    # fired sids are on disk (reopen-log-files flushes + reopens the outputs).
    flush_suricata_logs()
    eve_log = get_runtime_context().logs_dir / "suricata" / "eve.json"
    fired: set[int] = set()
    if not eve_log.exists():
        return fired
    try:
        with eve_log.open("rb") as fp:
            fp.seek(start_offset)
            raw = fp.read().decode("utf-8", errors="ignore")
    except OSError as exc:
        log_stage("rule_generalize_read_eve", "error", error=str(exc))
        return fired
    for line in raw.splitlines():
        if not _alert_seen_in_eve(line):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        signature_id = payload.get("alert", {}).get("signature_id")
        if isinstance(signature_id, int):
            fired.add(signature_id)
    return fired


def _normalize_group_match(match: str) -> str:
    return match or ""


def _deduce_blocked_dimensions(groups: list[MatchGroup], variants: list[GeneralizationVariant], fired_sids: set[int]) -> list[RuleGeneralizationCase]:
    """For each group, find the strictest constraint that still fired.

    Per the generalization tool's contract: among all FIRED variants, for each
    match group pick the strictest STICKY_BUFFER and CONTENT_MODIFIER set that
    still allowed a hit; compare with the original to mark whether that dimension
    had to be loosened (blocked) for the rule to fire.
    """
    fired_variants = [variant for variant in variants if variant.sid in fired_sids]
    cases: list[RuleGeneralizationCase] = []
    for index, group in enumerate(groups):
        # Restrict to fired variants that still carry the original match keyword.
        fired_same_kw = [
            v for v in fired_variants
            if index < len(v.groups) and v.groups[index].match == group.match
        ]

        # The strictest sticky among those: original sticky is the strictest
        # candidate ([orig, ""]), so if any fired variant kept it, keep it.
        best_sticky = group.sticky if any(
            v.groups[index].sticky == group.sticky for v in fired_same_kw
        ) else ""

        # The strictest modifier list among fired same-keyword variants. Strictness
        # is measured by (a) whether the modifier set is identical to the original,
        # then (b) how many narrowing modifiers remain — nocase widens matching so
        # it is never counted toward strictness.
        best_mods: list[str] = []
        best_mod_key: tuple[int, int, bool] | None = None
        for v in fired_same_kw:
            cand_mods = list(v.groups[index].modifiers)
            narrowing_count = sum(1 for m in cand_mods if _narrows_scope(m))
            preserved = tuple(sorted(set(cand_mods))) == tuple(sorted(set(group.modifiers)))
            has_nocase = any(_mod_name(m) == "nocase" for m in cand_mods)
            key = (int(preserved), narrowing_count, not has_nocase)
            if best_mod_key is None or key > best_mod_key:
                best_mod_key = key
                best_mods = cand_mods

        # Deduce blocked dimensions.
        keyword_blocked = not fired_same_kw  # no fired variant kept our keyword
        sticky_blocked = bool(group.sticky) and best_sticky != group.sticky
        modifier_blocked = list(best_mods) != list(group.modifiers)

        case = RuleGeneralizationCase(
            group_index=index,
            sticky=best_sticky,
            match_keyword=_normalize_group_match(group.match),
            modifiers=best_mods,
            sticky_blocked=sticky_blocked,
            modifier_blocked=modifier_blocked,
            keyword_blocked=keyword_blocked,
        )
        cases.append(case)
    return cases


def _mod_name(token: str) -> str:
    return token.strip().lower().split(":", 1)[0]


def _minimal_firing_cost(
    groups: list[MatchGroup],
    candidate_groups: list[MatchGroup],
) -> tuple[int, int, int, int, int]:
    """Return a lexicographic change cost for one fired variant.

    Removing a whole match group is categorically more disruptive than changing
    any of the constraints inside a group, so it is the dominant dimension. The
    remaining dimensions follow the rule's structural order: buffer, match
    keyword, then modifiers. A dropped group has no sticky or modifiers to
    compare; those removals are already represented by ``removed_groups``.
    """
    removed_groups = 0
    changed_buffers = 0
    changed_keywords = 0
    removed_modifiers = 0
    added_modifiers = 0
    for index, group in enumerate(groups):
        candidate = candidate_groups[index] if index < len(candidate_groups) else None
        if candidate is None or not candidate.match:
            removed_groups += 1
            continue
        if candidate.sticky != group.sticky:
            changed_buffers += 1
        if candidate.match != group.match:
            changed_keywords += 1

        original_semantic_modifiers = [
            modifier for modifier in group.modifiers
            if _mod_name(modifier) != "fast_pattern"
        ]
        candidate_semantic_modifiers = [
            modifier for modifier in candidate.modifiers
            if _mod_name(modifier) != "fast_pattern"
        ]
        original_modifiers = set(original_semantic_modifiers)
        candidate_modifiers = set(candidate_semantic_modifiers)
        original_scope_modifiers = {
            modifier for modifier in original_modifiers if _narrows_scope(modifier)
        }
        candidate_scope_modifiers = {
            modifier for modifier in candidate_modifiers if _narrows_scope(modifier)
        }
        removed_modifiers += len(original_scope_modifiers - candidate_scope_modifiers)
        added_modifiers += len(candidate_modifiers - original_modifiers)
    return (
        removed_groups,
        changed_buffers,
        changed_keywords,
        removed_modifiers,
        added_modifiers,
    )


def _minimal_firing_variant(
    groups: list[MatchGroup],
    variants: list[GeneralizationVariant],
    fired_sids: set[int],
) -> GeneralizationVariant | None:
    """Pick the fired variant with the lexicographically smallest change cost.

    Candidate enumeration is strict-to-loose, so retaining the first variant on
    an exact score tie preserves the more constrained candidate.
    """
    best_variant: GeneralizationVariant | None = None
    best_score: tuple[int, int, int, int, int] | None = None
    for variant in variants:
        if variant.sid not in fired_sids:
            continue
        score = _minimal_firing_cost(groups, variant.groups)
        if best_score is None or score < best_score:
            best_score = score
            best_variant = variant
    return best_variant


def _minimal_firing_rule(
    groups: list[MatchGroup],
    variants: list[GeneralizationVariant],
    fired_sids: set[int],
) -> str:
    """Return the least-changed fired rule, or an empty string when none fired."""
    variant = _minimal_firing_variant(groups, variants, fired_sids)
    return variant.rule_text if variant is not None else ""


def _build_diagnosis(
    original_groups: list[MatchGroup],
    minimal_rule: str,
    minimal_groups: list[MatchGroup] | None = None,
) -> str:
    """Return a human-readable diff of what changed to make a minimal variant fire.

    ``minimal_rule`` is the least-changed fired variant (from
    :func:`_minimal_firing_rule`). We re-parse it and diff each match group
    against the originals so the rule-gen agent can see, in one glance, which
    buffer/keyword/modifier it must change instead of reconciling the three
    per-group booleans itself.
    """
    if not minimal_rule:
        return ""
    if minimal_groups is None:
        _, minimal_groups, _ = parse_match_groups(minimal_rule)
    if not minimal_groups:
        return ""
    lines: list[str] = []
    for index, orig in enumerate(original_groups):
        mini = minimal_groups[index] if index < len(minimal_groups) else None
        if mini is None or not mini.match:
            lines.append(
                f"group {index} ({orig.match}): entire match group removed; "
                "its sticky buffer and modifiers are removed with it"
            )
            continue
        diffs: list[str] = []
        if mini.sticky != orig.sticky:
            diffs.append(f"buffer {orig.sticky or 'default'} -> {mini.sticky or 'default'}")
        if mini.match != orig.match:
            diffs.append(f"keyword {orig.match or '<none>'} -> {mini.match or '<drop>'}")
        if list(mini.modifiers) != list(orig.modifiers):
            diffs.append(f"modifiers {orig.modifiers or '<none>'} -> {mini.modifiers or '<none>'}")
        if diffs:
            lines.append(f"group {index} ({orig.match}): " + "; ".join(diffs))
    return "\n".join(lines)


def generalize_rule_for_positive_poc(  # noqa: PLR0913
    rule_text: str,
    poc_runtime_path: str,
    execution_plan: PocExecutionPlan,
    approved_command: str = "",
) -> RuleGeneralizationResult | str:
    """Replay generalized variants of an non-firing rule against a positive PoC.
    Use this tool when validate loop reports a false negative rule.

    Returns ``RuleGeneralizationResult`` on success, or a descriptive error
    string when preconditions are unmet (docker missing, Suricata/attacker not
    available, no variants, or transform sentinel markers are not clean).
    """
    shake_sur = shutil.which("docker")
    if shake_sur is None:
        raise Exception("docker not installed; cannot generalize rule by replay")
    if not poc_runtime_path:
        raise Exception("poc_runtime_path is required to replay the generalization variants")

    variants = enumerate_generalization_variants(rule_text)
    if not variants:
        return "no matching match-groups found in rule; cannot generalize"
    total = len(variants)

    all_rules = "\n".join(v.rule_text for v in variants)
    log_stage(
        "rule_generalize_start",
        "ok",
        {"variants": total, "first_rule": rule_text},
    )

    compile_result = compile_suricata_rule(all_rules)
    if not compile_result.success:
        detail = (
            compile_result.stderr
            or compile_result.stdout
            or "unknown compile error"
        ).strip()
        return (
            f"variant batch failed to compile in the running Suricata container "
            f"({total} variants): {detail[:4000]}"
        )


    # In-process batch replay: clear eve.json, reopen log files so Suricata
    # rebuilds a fresh eve.json (rm -f alone leaves the old fd writing to the
    # unlinked inode — alerts would be invisible on the host), reload the
    # variant batch into the running engine, take the offset, replay once.
    clear_suricata_logs_in_container()
    reopen_result = flush_suricata_logs()
    if not reopen_result.success:
        return "failed to reopen Suricata log files before replay: " + (
            reopen_result.stderr or reopen_result.stdout or ""
        )
    reload_result = reload_rules()
    if not reload_result.success:
        return "failed to reload the variant batch into the running Suricata engine: " + (
            reload_result.stderr or reload_result.stdout or ""
        )

    offset = get_eve_log_offset()
    execution = run_poc_in_attacker(poc_runtime_path, execution_plan, approved_command)

    fired = _read_fired_sids(offset)
    if not execution.poc_executed:
        return "PoC did not execute during generalization replay: " + (
            execution.stderr or execution.stdout or "unknown"
        )

    variant_by_sid: dict[int, list[MatchGroup]] = {}
    for variant in variants:
        if variant.sid in fired:
            variant_by_sid[variant.sid] = variant.groups

    _, original_groups, _ = parse_match_groups(rule_text)
    per_group = _deduce_blocked_dimensions(original_groups, variants, fired)
    minimal_variant = _minimal_firing_variant(original_groups, variants, fired)
    minimal_rule = minimal_variant.rule_text if minimal_variant is not None else ""
    diagnosis = _build_diagnosis(
        original_groups,
        minimal_rule,
        minimal_variant.groups if minimal_variant is not None else None,
    )


    # Restore the original rule so the planner's next validation sees the real rule.
    compile_suricata_rule(rule_text)
    reload_rules()
    flush_suricata_logs()

    result = RuleGeneralizationResult(
        original_rule=rule_text,
        per_group=per_group,
        minimal_firing_rule=minimal_rule,
        diagnosis=diagnosis,
    )
    
    log_stage("rule_generalize_output", "ok", input_data=rule_text, output_data=result.model_dump())
    return result
