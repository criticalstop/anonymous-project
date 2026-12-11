"""Suricata rule relaxation/candidate generalization for "why did my rule miss".

Takes a single Suricata rule that failed to alert on a positive PoC and
enumerates progressively-looser variants of its matching constraints:

- each ``content``/``pcre`` MATCH_KEYWORD may be kept, generalized (pcre), or
  dropped;
- each piece of CONTENT_MODIFIER that narrows scope (``offset``, ``depth``,
  ``distance``, ``within``, ``startswith``, ``endswith``, ``fast_pattern``) may be
  dropped cumulatively, and ``nocase`` may be added as the loosest stage;
- each STICKY_BUFFER run may be kept or dropped (falling back to the default
  buffer).

Because a sticky buffer in Suricata applies to *every* subsequent match until
the next sticky, the parser here first resolves the linear option list into
``MatchGroup`` objects (each carrying its inherited sticky), then generalization
happens at the run level so re-emission stays well-defined: all groups in one
sticky run either keep their sticky or drop it together.

The tool is Docker-free; ``app/tools/rule_generalize_runner.py`` does the actual
Suricata replay and eve.json sid extraction.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from app.tools.rule_normalizer import (
    _classify,
    _split_header_options,
    _split_options,
    normalize_rule,
)


BASE_SID = 9_000_000
MAX_VARIANTS = 1000
_BOUNDED_QUANTIFIER_RE = re.compile(r"\{[0-9]+(?:,[0-9]*)?\}")

# content modifiers that narrow the match scope (i.e. removing them loosens).
# nocase widens, and fast_pattern is a performance hint rather than a semantic
# constraint, so neither belongs in this set.
_SCOPE_NARROWING_MODIFIERS = {
    "offset", "depth", "distance", "within", "startswith", "endswith",
}

# Keywords that fix the flow direction / protocol context and MUST survive
# generalization verbatim: dropping e.g. `flow:` makes Suricata 8 reject
# http_raw_header signatures ("without a flow direction").
_DIRECTION_KEYWORDS = {"flow", "flow.pkts", "flow.bytes", "app-layer-protocol", "filestore"}


@dataclass
class MatchGroup:
    """One (STICKY_BUFFER?) (MATCH_KEYWORD [CONTENT_MODIFIERS]*) unit."""

    sticky: str = ""            # active sticky buffer or "" = default buffer
    match: str = ""             # e.g. 'content:"/test"' or 'pcre:"/x/i"'
    modifiers: list[str] = field(default_factory=list)


@dataclass
class GeneralizationVariant:
    """One concrete candidate rule (distinct sid), plus its constraint choices."""

    sid: int
    groups: list[MatchGroup]
    rule_text: str
    label: str


def _kw(token: str) -> str:
    return token.strip().split(":", 1)[0].lower()


def parse_match_groups(rule_text: str) -> tuple[str, list[MatchGroup], list[str]]:
    """Split a single rule into (header, match_groups, direction_options).

    Suricata sticky semantics: once a sticky buffer token appears, it applies to
    every following match keyword until the next sticky token. We walk the token
    list and record that inherited sticky on each match group. Meta options
    (sid/msg/...) are discarded; per-variant sid/msg are regenerated. Direction
    keywords (``flow``, ``flow.pkts``, ``flow.bytes``, ``app-layer-protocol``,
    ``filestore``) are returned verbatim in ``direction_options`` so variants
    can re-emit them — dropping ``flow`` makes Suricata 8 reject e.g.
    http_raw_header signatures ("without a flow direction").
    """
    rule = rule_text.strip()
    header, options = _split_header_options(rule)
    if options is None:
        return header or rule, [], []
    groups: list[MatchGroup] = []
    direction_options: list[str] = []
    active_sticky = ""
    for token in _split_options(options):
        kind, text = _classify(token)
        if kind == "sticky":
            # `pkt_data` resets/clears the sticky buffer rather than setting one,
            # so it maps to the empty (default-buffer) state.
            active_sticky = "" if text.lower() == "pkt_data" else text.lower()
        elif kind == "match":
            groups.append(MatchGroup(sticky=active_sticky, match=text))
        elif kind == "modifier":
            if groups:
                groups[-1].modifiers.append(text)
            # dangling modifier without a match group is ignored
        elif kind == "meta" and _kw(text) in _DIRECTION_KEYWORDS:
            direction_options.append(text)
    return header or rule, groups, direction_options


def _split_match_keyword(match: str) -> tuple[str, str]:
    """Return (keyword, remainder-after-keyword) for a content/!content/pcre token.

    e.g. 'content:"/test"' -> ('content', ':"/test"');
         'pcre:"/a\\d+/i"' -> ('pcre', ':"/a\\d+/i"').
    """
    key = _kw(match)
    return key, match[len(key):].lstrip()


def _pcre_pattern(match: str) -> str:
    """Extract the pure pattern string from a pcre token, e.g. '"/a\\d+/i"' -> '/a\\d+/i'."""
    _, rest = _split_match_keyword(match)
    parsed = re.fullmatch(r'"([^"]*)"', rest.lstrip(":"))
    return parsed.group(1) if parsed else ""


def _is_pcre(match: str) -> bool:
    return _kw(match) == "pcre"


def _pcre_is_relative(match: str) -> bool:
    """Return whether a pcre token carries Suricata's relative-match flag."""
    raw = _pcre_pattern(match)
    if "/" not in raw:
        return False
    flags = raw.rsplit("/", 1)[1]
    return "R" in flags or "relative" in flags.lower()


def _modifier_name(token: str) -> str:
    return token.strip().lower().split(":", 1)[0]


def _narrows_scope(token: str) -> bool:
    return _modifier_name(token) in _SCOPE_NARROWING_MODIFIERS


def generalize_pcre_class(pattern: str) -> str:
    """Replace character classes and PCRE shorthand classes inside a raw pattern with '.'.

    Quantifiers ({m,n}, +, ?) are left untouched here; use
    :func:`generalize_pcre_quantifier` for those.
    """
    def _replace_class(match: re.Match[str]) -> str:
        return "."

    pattern = re.sub(r"\[[^\]]*\]", _replace_class, pattern)
    # shorthand classes like \d \w \s \D \W \S \h \H \v \V \N
    pattern = re.sub(r"\\[dDwWsShHvVN]", ".", pattern)
    return pattern


def _is_escaped(text: str, index: int) -> bool:
    """Return whether the character at ``index`` is escaped by a backslash."""
    backslashes = 0
    cursor = index - 1
    while cursor >= 0 and text[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return backslashes % 2 == 1


def _character_class_end(pattern: str, start: int) -> int:
    """Return the index just past the PCRE character class beginning at ``start``."""
    cursor = start + 1
    if cursor < len(pattern) and pattern[cursor] in "^]":
        cursor += 1
    while cursor < len(pattern):
        if pattern[cursor] == "\\":
            cursor += 2
            continue
        if pattern[cursor] == "]":
            return cursor + 1
        cursor += 1
    return len(pattern)


def generalize_pcre_quantifier(pattern: str) -> str:
    """Replace bounded quantifiers {m,n} / {m,} / {m} with '*' for candidates.

    PCRE quantifiers may carry a lazy (``?``) or possessive (``+``) suffix.
    Those suffixes are consumed as part of the quantifier rather than replaced
    independently, which would otherwise turn valid patterns such as ``.*?``
    into the invalid pattern ``.**``.

    Escaped metacharacters, character classes, and group prefixes such as
    ``(?:`` and ``(?=`` are preserved verbatim.

    Returns the input unchanged when nothing can be rewritten, so callers can
    deduplicate.
    """
    out: list[str] = []
    changed = False
    cursor = 0
    while cursor < len(pattern):
        char = pattern[cursor]

        if char == "\\":
            end = min(cursor + 2, len(pattern))
            out.append(pattern[cursor:end])
            cursor = end
            continue

        if char == "[":
            end = _character_class_end(pattern, cursor)
            out.append(pattern[cursor:end])
            cursor = end
            continue

        # `?` immediately after an unescaped `(` introduces a PCRE group
        # construct, not a quantifier.
        if (
            char == "?"
            and cursor > 0
            and pattern[cursor - 1] == "("
            and not _is_escaped(pattern, cursor - 1)
        ):
            out.append(char)
            cursor += 1
            continue

        if char == "{":
            bounded = _BOUNDED_QUANTIFIER_RE.match(pattern, cursor)
            if bounded:
                end = bounded.end()
                if end < len(pattern) and pattern[end] in "?+":
                    end += 1
                out.append("*")
                changed = True
                cursor = end
                continue

        if char == "*":
            out.append("*")
            if cursor + 1 < len(pattern) and pattern[cursor + 1] in "?+":
                changed = True
                cursor += 2
            else:
                cursor += 1
            continue

        if char in "+?":
            out.append("*")
            changed = True
            if cursor + 1 < len(pattern) and pattern[cursor + 1] in "?+":
                cursor += 2
            else:
                cursor += 1
            continue

        out.append(char)
        cursor += 1

    generalized = "".join(out)
    return generalized if changed else pattern


def _dedupe(seq: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in seq:
        item = item.strip()
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _wrap_pcre(key: str, pattern: str) -> str:
    return f'{key}:"{pattern}"' if key else ""


def _pcre_candidates(match: str) -> list[str]:
    """strict -> loose match keyword candidates for a pcre token.

    Candidates:
    1. original pcre
    2. class-generalized (character classes/shorthand -> .)
    3. quantifier-generalized ({m,n}/{m,}/{m}/+/? -> *)
    4. both class- and quantifier-generalized
    5. "" (drop the pcre)
    """
    key, _ = _split_match_keyword(match)
    raw = _pcre_pattern(match)
    if not raw:
        return [match]
    classed = generalize_pcre_class(raw)
    quanted = generalize_pcre_quantifier(raw)
    both = generalize_pcre_quantifier(classed)
    candidates: list[str] = [_wrap_pcre(key, raw)]
    if classed != raw:
        candidates.append(_wrap_pcre(key, classed))
    if quanted != raw:
        candidates.append(_wrap_pcre(key, quanted))
    if both != raw and both != classed and both != quanted:
        candidates.append(_wrap_pcre(key, both))
    candidates.append("")  # loosest: drop the pcre entirely
    # preserve the empty candidate (drop-the-pcre) -- dedupe would strip it
    seen: set[str] = set()
    out: list[str] = []
    for cand in candidates:
        if cand and cand in seen:
            continue
        seen.add(cand)
        out.append(cand)
    out.append("")
    return out


def _content_candidates(match: str) -> list[str]:
    """strict -> loose match keyword candidates for a content/!content token."""
    return [match, ""]


def _modifier_candidates(modifiers: list[str]) -> list[list[str]]:
    """strict -> loose content-modifier-stage lists.

    Stage 0: the original modifiers verbatim.
    Then, accumulating: remove each narrowing modifier one at a time while
    preserving the order of all remaining modifiers. The generator never
    permutes modifiers because their relative order is not a semantic
    generalization dimension.
    Finally, append `nocase` (if not already present) as the loosest stage.
    """
    originals = [m for m in modifiers]
    stages: list[list[str]] = [list(originals)]
    narrowed = [m for m in originals if _narrows_scope(m)]
    remaining = list(originals)
    for modifier in narrowed:
        remaining = [m for m in remaining if m != modifier]
        stages.append(list(remaining))
    if not any(_modifier_name(m) == "nocase" for m in originals):
        stages.append(list(remaining) + ["nocase"])
    else:
        # ensure baseline no-narrowing stage is present
        if list(remaining) not in stages:
            stages.append(list(remaining))
    # dedupe
    seen: set[tuple[str, ...]] = set()
    out: list[list[str]] = []
    for stage in stages:
        key = tuple(stage)
        if key not in seen:
            seen.add(key)
            out.append(stage)
    return out


@dataclass
class _Run:
    sticky: str
    group_indices: list[int]


def _sticky_runs(groups: list[MatchGroup]) -> list[_Run]:
    runs: list[_Run] = []
    current: _Run | None = None
    for index, group in enumerate(groups):
        if current is None or current.sticky != group.sticky:
            current = _Run(sticky=group.sticky, group_indices=[index])
            runs.append(current)
        else:
            current.group_indices.append(index)
    return runs


def _relative_pcre_constraints_satisfied(groups: list[MatchGroup]) -> bool:
    """Check that every relative pcre still has a valid anchor.

    Suricata rejects ``pcre:".../R"`` unless a preceding positive content match
    exists in the same effective buffer. Generalization can independently drop
    that content or move the pcre to the default buffer, so invalid combinations
    must be filtered before they are assigned sids and batch-compiled.
    """
    for index, group in enumerate(groups):
        if not group.match or not _is_pcre(group.match):
            continue
        if not _pcre_is_relative(group.match):
            continue

        previous = next(
            (
                candidate
                for candidate in reversed(groups[:index])
                if candidate.match
            ),
            None,
        )
        if previous is None:
            return False
        if previous.sticky != group.sticky:
            return False
        if _kw(previous.match) not in ("content", "http.uri_pattern"):
            return False
    return True


def _reemit_variant(
    header: str,
    groups: list[MatchGroup],
    sid: int,
    base_msg: str,
    direction_options: list[str] | None = None,
    **_: object,
) -> str:
    """Rebuild a full rule from generalized groups.

    Validity rules enforced here:

    1. A group whose MATCH_KEYWORD is empty must be dropped entirely — its
       STICKY_BUFFER and CONTENT_MODIFIERS carry no meaning without a payload
       keyword, so they are suppressed too. This keeps Suricata from assembling
       a rule where, e.g., ``http.method; content:"/../../";`` makes the wrong
       content inherit the wrong buffer.
    2. When a non-empty group has an empty sticky (the run's buffer was dropped)
       but a PREVIOUS run's sticky is still active in the token stream, emit
       ``pkt_data;`` to explicitly reset to the default buffer. Without this,
       Suricata would keep applying the earlier sticky to the new keyword.

    ``**_**`` allows callers to pass extra context (e.g. the original groups)
    without breaking the signature.
    """
    options: list[str] = []
    prev_sticky = "\0"  # sentinel forces the first run's sticky to be emitted
    emitted_sticky: str | None = None
    for group in groups:
        if not group.match:
            # Bug 3: empty payload keyword -> suppress sticky + modifiers.
            continue
        sticky = group.sticky
        if sticky and sticky != prev_sticky:
            options.append(f"{sticky};")
            prev_sticky = sticky
            emitted_sticky = sticky
        elif not sticky and emitted_sticky and emitted_sticky != "\0":
            # Bug 4: a previous sticky is still active but must NOT apply here.
            options.append("pkt_data;")
            emitted_sticky = "\0"
            prev_sticky = "\0"
        options.append(f"{group.match};")
        # Content modifiers (nocase/depth/offset/...) may ONLY legally follow a
        # `content:` / `!content:` keyword. A pcre group carries case-insensitivity
        # via its own `/i` flag, so both the original-rule and _modifier_candidates-
        # synthesized content modifiers on a pcre group are Validity* artifacts that
        # cannot be re-emitted after `pcre:`.
        is_content_kw = _kw(group.match) in ("content", "!content", "http.uri_pattern")
        if is_content_kw:
            options.extend(f"{m};" for m in group.modifiers)
    body = " ".join(options).strip()
    msg_text = base_msg or "rule generalization candidate"
    segments = [f'msg:"{msg_text} #g{sid}";', f"sid:{sid};"]
    segments.extend(f"{token};" for token in (direction_options or []))
    if body:
        segments.append(body)
    return f"{header} ({' '.join(segments)})"


def enumerate_generalization_variants(rule_text: str, sid_base: int = BASE_SID) -> list[GeneralizationVariant]:
    """Generate ordered (strict -> loose) candidate rules for one rule.

    Returns a list up to ``MAX_VARIANTS``. The first variant always equals the
    original rule (re-emitted with a fresh sid). If the input contains multiple
    rules, only the first rule is generalized (callers pass the joined planner
    rule text).

    Sticky relaxation is run-level: all groups sharing one sticky buffer either
    keep it or all drop it, so emitted rules stay Suricata-valid.

    Invalid / useless variants are dropped before sid assignment:
    - a variant that drops every payload keyword (empty rule) is removed;
    - a relative pcre whose preceding content anchor was dropped, changed buffer,
      or replaced by another pcre is removed because Suricata rejects it;
    - duplicate emitted rule text (same options, different combination path) is
      removed. sids are assigned contiguously over the kept variants only, so
      they always correspond exactly to what the runner batch-loads.
    """
    first_rule = rule_text.strip().splitlines()[0].strip() if rule_text.strip() else ""
    header, groups, direction_options = parse_match_groups(first_rule)
    if not groups:
        return []
    if len(groups) > 12:
        # defensive safety: bounded group count.
        return []

    runs = _sticky_runs(groups)

    # Decide sticky candidates at run level: each non-default run is on or off.
    run_sticky_options: list[list[str]] = []
    for run in runs:
        run_sticky_options.append([run.sticky, ""] if run.sticky else [""])

    # Build per-group match-keyword / modifier choices; sticky is chosen per-run
    # and assigned to every group in that run afterwards.
    per_group_choices: list[list[MatchGroup]] = []
    for group in groups:
        kw_choices = _keyword_candidates(group.match)
        mod_choices = _modifier_candidates(group.modifiers)
        per_group_choices.append(
            [MatchGroup(match=kw, modifiers=mods) for kw in kw_choices for mods in mod_choices]
        )

    # Build candidate group lists (before sid assignment).
    candidate_combos: list[list[MatchGroup]] = []
    seen_text: set[str] = set()
    for run_sticky_combo in _product(run_sticky_options):
        sticky_by_run = {i: run_sticky_combo[i] for i in range(len(runs))}
        # map group index -> run index
        run_of_group: dict[int, int] = {}
        for run_index, run in enumerate(runs):
            for group_index in run.group_indices:
                run_of_group[group_index] = run_index
        for group_combo in _product(per_group_choices):
            final_groups: list[MatchGroup] = []
            for group_index, chosen in enumerate(group_combo):
                if not chosen.match:
                    # A dropped match keyword has no effective buffer or modifier:
                    # Suricata does not emit either of them without a match to bind.
                    final_groups.append(MatchGroup())
                    continue
                run_index = run_of_group[group_index]
                sticky = sticky_by_run[run_index]
                final_groups.append(
                    MatchGroup(
                        sticky=sticky or "",
                        match=chosen.match,
                        modifiers=list(chosen.modifiers),
                    )
                )
            if candidate_combos and len(candidate_combos) >= MAX_VARIANTS:
                break
            if not _relative_pcre_constraints_satisfied(final_groups):
                continue
            # normalize once, ignoring sid placeholders, to dedupe exact duplicates
            rule = _reemit_variant(
                header,
                final_groups,
                0,  # sid not yet assigned; dedupe on stable text below
                base_msg=_extract_msg(first_rule),
                direction_options=direction_options,
                original_groups=groups,
            )
            normalized, _ = normalize_rule(rule)
            stable = re.sub(r"\bsid:\d+;", "", normalized).strip()
            if not _has_any_match(final_groups):
                # Bug 1: empty rule (every payload keyword dropped).
                continue
            if stable in seen_text:
                # Bug 2: duplicate rule text.
                continue
            seen_text.add(stable)
            candidate_combos.append(final_groups)

    variants: list[GeneralizationVariant] = []
    for sid_shift, final_groups in enumerate(candidate_combos):
        rule = _reemit_variant(
            header,
            final_groups,
            sid_base + sid_shift,
            base_msg=_extract_msg(first_rule),
            direction_options=direction_options,
            original_groups=groups,
        )
        normalized, _ = normalize_rule(rule)
        if normalized.strip():
            rule = normalized.strip()
        variants.append(
            GeneralizationVariant(
                sid=sid_base + sid_shift,
                groups=final_groups,
                rule_text=rule,
                label=_variant_label(final_groups, groups),
            )
        )
    return variants


def _has_any_match(groups: list[MatchGroup]) -> bool:
    """True when at least one group still carries a non-empty payload keyword."""
    return any(g.match for g in groups)


def _extract_msg(rule: str) -> str:
    m = re.search(r'\bmsg\s*:\s*"([^"]*)"', rule)
    return m.group(1) if m else ""


def _keyword_candidates(match: str) -> list[str]:
    if not match:
        return [""]
    if _is_pcre(match):
        return _pcre_candidates(match)
    return _content_candidates(match)


def _variant_label(groups: list[MatchGroup], originals: list[MatchGroup]) -> str:
    parts = []
    for i, (group, orig) in enumerate(zip(groups, originals)):
        diff = []
        if group.sticky != orig.sticky:
            diff.append(f"buf:{orig.sticky or 'default'}->{group.sticky or 'default'}")
        if group.match != orig.match:
            diff.append(f"kw:{group.match or '<drop>'}")
        if list(group.modifiers) != list(orig.modifiers):
            diff.append(f"mod:{';'.join(group.modifiers) or '<drop>'}")
        if diff:
            parts.append(f"g{i}[" + ",".join(diff) + "]")
    return " ".join(parts) if parts else "original"


def _product(choices: list[list[MatchGroup]]):
    """Cartesian product preserving order (strictest choices first)."""
    result: list[list[MatchGroup]] = [[]]
    for choice_list in choices:
        result = [prev + [choice] for prev in result for choice in choice_list]
    return result


if __name__ == "__main__":
    for v in enumerate_generalization_variants(r'alert http any any -> any any (msg:"CVE-2021-26855 ProxyLogon SSRF Probe - Microsoft Exchange"; flow:established,to_server; http.method; content:"GET"; nocase; http.uri.raw; content:"/owa/auth/"; nocase; http.cookie; content:"X-AnonResource=true"; nocase; content:"X-AnonResource-Backend="; nocase; content:"X-BEResource="; nocase; metadata:cve CVE-2021-26855; classtype:web-application-attack; sid:2021268551; rev:1;)'):
        print(v.rule_text)
