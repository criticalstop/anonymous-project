"""Pure gate logic for negative-PoC discrimination.

Extracted from ``app/orchestrator/planner.py`` so the per-candidate verdict
contract (``List[NegativePocJudgeResult]``) and the accumulate-up-to-max
semantics can be unit-tested without importing the orchestrator's heavy
dependencies. The planner uses ``resolve_failed_negatives`` to decide which
candidates fail and must be regenerated next iteration, then ``merge_passed``
to keep the running set across iterations, and ``success_threshold`` to know
when the gate is satisfied.
"""

from __future__ import annotations

from typing import Iterable

from app.models import NegativePocCandidateObservation, NegativePocJudgeResult


def resolve_failed_negatives(
    verdicts: Iterable[NegativePocJudgeResult],
    candidates: Iterable[NegativePocCandidateObservation],
) -> tuple[set[str], list[str], list[NegativePocCandidateObservation]]:
    """Split candidates into passed notes vs failed candidates given judge verdicts.

    * A candidate fails when its verdict has ``is_passed=false`` AND a non-empty
      ``failure_reason``. A missing verdict (the judge reply did not cover the
      candidate) or a reject with an empty reason is treated as ACCEPTED so a
      malformed LLM reply cannot silently kill the gate or loop forever.
    * Returns ``(failed_labels, passed_notes, failed_candidates)``.
      ``passed_notes`` feeds the generator's semantic-disjointness constraint;
      ``failed_candidates`` feeds the next-iteration retry feedback.
    """
    verdict_by_label = {v.candidate_label: v for v in verdicts}
    candidate_list = list(candidates)
    candidate_labels = {c.candidate_label for c in candidate_list}

    failed_labels = {
        label
        for label, v in verdict_by_label.items()
        if not v.is_passed and v.failure_reason
    } & candidate_labels

    passed_notes: list[str] = []
    failed_candidates: list[NegativePocCandidateObservation] = []
    for candidate in candidate_list:
        if candidate.candidate_label not in failed_labels:
            if candidate.deweaponization_note:
                passed_notes.append(candidate.deweaponization_note)
            continue
        failed_candidates.append(candidate)
    return failed_labels, passed_notes, failed_candidates


def success_threshold(max_neg_poc: int) -> int:
    """Return the accepted-candidate count at which generation stops.

    ``MAX_NEGATIVE_POCS`` is an upper bound. The agent may terminate earlier
    with a legitimate ``no_applicable_candidate`` result, in which case any
    candidates already accepted remain valid.
    """
    if max_neg_poc <= 0:
        return 0
    return max_neg_poc


def negative_gate_satisfied(
    accumulated: list[NegativePocCandidateObservation],
    max_neg_poc: int,
) -> bool:
    """Return whether the accepted-negative generation cap has been reached."""
    required = success_threshold(max_neg_poc)
    return required > 0 and len(accumulated) >= required


def merge_passed(
    accumulated: list[NegativePocCandidateObservation],
    this_round: Iterable[NegativePocCandidateObservation],
    max_neg_poc: int,
) -> list[NegativePocCandidateObservation]:
    """Append candidates accepted this round to the running set, deduped and capped.

    The caller is expected to have already filtered ``this_round`` to the
    candidates that survived ``resolve_failed_negatives``. The function simply
    appends them (skipping duplicates by ``candidate_label``) and trims to
    ``max_neg_poc`` so the running set never exceeds the upper bound.
    """
    seen = {c.candidate_label for c in accumulated}
    merged = list(accumulated)
    for candidate in this_round:
        if candidate.candidate_label in seen:
            continue
        merged.append(candidate)
        seen.add(candidate.candidate_label)
        if len(merged) >= max_neg_poc:
            break
    return merged[:max_neg_poc]
