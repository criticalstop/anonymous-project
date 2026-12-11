"""Suricata rule format pre-validation & normalization.

Provides a pydantic_ai-callable tool ``prevalidate_rule`` that takes a single
Suricata rule string and rewrites it so that:

1. content-modifier style ``content:"x"; http.uri;`` becomes sticky-buffer
   style ``http.uri; content:"x";`` (a sticky buffer must precede the match it
   constrains).
2. A sticky buffer appears at most once per rule; repeated sticky buffers are
   merged so all their matches are grouped under a single occurrence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Sticky buffers in Suricata. Grouped by direction for documentation; the
# set itself is used for classification only.
STICKY_BUFFERS = {
    # request direction (to_server)
    "http.accept", "http.accept_enc", "http.accept_lang",
    "http.host", "http.host.raw", "http.method", "http.referer",
    "http.request_body", "http.request_header", "http.request_line",
    "http.uri", "http.uri.raw", "http.user_agent",
    # response direction (to_client)
    "http.location", "http.response_body", "http.response_header",
    "http.response_line", "http.server", "http.stat_code", "http.stat_msg",
    # either direction
    "http.connection", "http.content_len", "http.content_type", "http.cookie",
    "http.header", "http.header.raw", "http.header_names", "http.protocol",
    "http.start",
    # other
    "file.data",
    # default payload buffer (raw packet payload), used to reset a sticky buffer
    "pkt_data"
}

# Tokens that introduce a match (and are constrained by a preceding sticky buffer).
MATCH_KEYS = {"content", "!content", "pcre"}

# Content/pcre modifiers that must move together with the match they follow.
MODIFIER_KEYS = {
    "nocase", "depth", "offset", "distance", "within",
    "fast_pattern", "startswith", "endswith",
}

ALLOWED_KW = MATCH_KEYS | MODIFIER_KEYS | STICKY_BUFFERS | {"flow", "flowbits", "xbits", "dtype", "tag", "gid", "priority", "threshold", "detection_filter", "suppress", "metadata", "reference", "classtype", "message", "msg", "rev", "sid"}


@dataclass
class _Unit:
    kind: str  # 'sticky' | 'match' | 'meta'
    text: str = ""
    tokens: list[str] = field(default_factory=list)


def _strip_markdown(text: str) -> str:
    """Remove a surrounding ``` fence if the LLM wrapped the rule in one."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def _split_header_options(rule: str) -> tuple[str, str | None]:
    """Return (header, options) split on the outer parentheses."""
    lp = rule.find("(")
    rp = rule.rfind(")")
    if lp == -1 or rp == -1 or rp <= lp:
        return rule, None
    return rule[:lp].strip(), rule[lp + 1 : rp].strip()


def _kw(token: str) -> str:
    """Normalized keyword name of a rule option token."""
    return token.strip().lower().split(":", 1)[0]


def _sanitized(token: str) -> str:
    """Strip a leading '!' from a negated keyword (e.g. !content -> content)."""
    k = token.strip()
    return k[1:] if k.startswith("!") else k


def _known_option(token: str) -> bool:
    """Whether an option token is a known Suricata keyword.

    Considers the stick buffer set, match keys, modifiers, header options, and
    metas. Returns True when the whole token is a known keyword (bare, or in the
    `keyword:value` form with a *known* bare keyword, such that a typo like
    `http.uri:true` is not accepted).
    """
    k = _kw(token)
    if k in STICKY_BUFFERS or k in MATCH_KEYS or k in MODIFIER_KEYS:
        return True
    k2 = _sanitized(k)
    if k2 in MATCH_KEYS:  # !content:...
        return True
    if k in _HEADER_OPTION_KEYS:
        return True
    # `keyword:value` meta option whose bare keyword is unknown -> typo
    if ":" in (token.strip()) and k not in _KNOWN_META_KEYWORDS:
        return False
    return k in _KNOWN_META_KEYWORDS


# Bare keywords that need no value (besides sticky buffers / modifiers).
_BARE_KEYWORDS = set(STICKY_BUFFERS) | set(MATCH_KEYS) | set(MODIFIER_KEYS) | {"fast_pattern", "prefilter"}
# value-taking meta options that are always safe.
_KNOWN_META_KEYWORDS = {
    "sid", "rev", "msg", "classtype", "reference", "metadata", "flow",
    "flowbits", "xbits", "dtype", "tag", "gid", "priority", "threshold",
    "detection_filter", "suppress", "content", "pcre", "distance", "within",
    "depth", "offset", "nocase", "startswith", "endswith", "byte_test",
    "byte_jump", "byte_extract", "bsize", "dsize", "rawbytes", "sameip",
    "itype", "icode", "tos", "id", "fragbits", "flags", "ttl", "ipopts",
    "fragoffset", "window", "isdataat", "base64_data", "base64_decode",
    "http_client_body", "http_method", "http_uri", "http_user_agent",
    "http_cookie", "http_accept", "http_accept_lang", "http_accept_enc",
    "http_connection", "http_content_type", "http_content_len", "http_header",
    "http_host", "http_referer", "http_request_line", "http_server",
    "http_location", "http_stat_code", "http_stat_msg", "http_status_code",
    "http_response_line", "dce_iface", "dce_opnum", "dce_stub_data", "app-layer", "file.magic",
}
_HEADER_OPTION_KEYS = {"action", "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "direction"}


def _split_options(options: str) -> list[str]:
    """Split rule options on ';' that appear outside double quotes.

    This keeps content/pcre/msg values with embedded ';' or escaped quotes
    intact as single tokens.
    """
    tokens: list[str] = []
    buf: list[str] = []
    in_quote = False
    escaped = False
    for ch in options:
        if in_quote:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
        else:
            if ch == '"':
                in_quote = True
                buf.append(ch)
            elif ch == ";":
                token = "".join(buf).strip()
                if token:
                    tokens.append(token)
                buf = []
            else:
                buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        tokens.append(tail)
    return tokens


def _classify(token: str) -> tuple[str, str]:
    t = token.strip()
    lt = t.lower()
    if lt in STICKY_BUFFERS:
        return ("sticky", lt)
    key = lt.split(":", 1)[0]
    if key in MATCH_KEYS:
        return ("match", t)
    if key in MODIFIER_KEYS:
        return ("modifier", t)
    return ("meta", t)


def _build_units(tokens: list[str]) -> list[_Unit]:
    """Group tokens into sticky / match(+modifiers) / meta units."""
    units: list[_Unit] = []
    i = 0
    n = len(tokens)
    while i < n:
        kind, text = _classify(tokens[i])
        if kind == "match":
            group = [text]
            i += 1
            while i < n and _classify(tokens[i])[0] == "modifier":
                group.append(tokens[i])
                i += 1
            units.append(_Unit("match", tokens=group))
        elif kind == "sticky":
            units.append(_Unit("sticky", text=text))
            i += 1
        else:
            units.append(_Unit("meta", text=text))
            i += 1
    return units


def _sticky_is_trailing(units: list[_Unit], idx: int) -> bool:
    """True when the sticky unit at idx has no match unit after it.

    Only a trailing sticky buffer (e.g. ``content:"x"; http.uri; sid:1;``) is
    treated as a misplaced modifier for the matches that precede it. A sticky
    buffer followed by further matches naturally belongs to those matches, so
    we leave it alone (e.g. ``content:"ua"; http.uri; content:"index.php";``).
    """
    for k in range(idx + 1, len(units)):
        if units[k].kind == "match":
            return False
    return True


def _pcre_is_relative(token: str) -> bool:
    value = token.split(":", 1)[1].strip() if ":" in token else ""
    value = value.rstrip('"')
    if "/" not in value:
        return False
    flags = value.rsplit("/", 1)[1]
    return "R" in flags or "relative" in flags.lower()


def _reorder_units(units: list[_Unit]) -> list[str]:
    """Emit tokens in corrected order, hoisting misplaced sticky buffers and
    deduplicating repeated sticky buffers."""
    result: list[str] = []
    last_sticky: str | None = None
    n = len(units)
    for i in range(n):
        kind = units[i].kind
        if kind == "match":
            # Nearest preceding sticky buffer wins (sticky persists until changed).
            prev: str | None = None
            for j in range(i - 1, -1, -1):
                if units[j].kind == "sticky":
                    prev = units[j].text
                    break
            if prev is not None:
                sticky_name = prev
            else:
                # No preceding sticky: only adopt a following sticky if it is
                # trailing (nothing but meta tokens after it).
                sticky_name = None
                for j in range(i + 1, n):
                    if units[j].kind == "sticky":
                        if _sticky_is_trailing(units, j):
                            sticky_name = units[j].text
                        break
            has_pcre = any(
                _kw(token) == "pcre"
                for token in units[i].tokens
            )
            relative_pcre = any(
                _kw(token) == "pcre" and _pcre_is_relative(token)
                for token in units[i].tokens
            )
            if has_pcre:
                # Preserve relative PCRE state, and preserve/reset pkt_data
                # explicitly. Raw sticky buffers cannot constrain a global
                # PCRE, so those need a pkt_data reset as well.
                if relative_pcre:
                    if sticky_name and last_sticky != sticky_name:
                        result.append(sticky_name)
                        last_sticky = sticky_name
                elif sticky_name == "pkt_data":
                    if last_sticky != "pkt_data":
                        result.append("pkt_data")
                        last_sticky = "pkt_data"
                elif sticky_name and sticky_name.endswith(".raw"):
                    if last_sticky != "pkt_data":
                        result.append("pkt_data")
                        last_sticky = "pkt_data"
            elif sticky_name and last_sticky != sticky_name:
                result.append(sticky_name)
                last_sticky = sticky_name
            result.extend(units[i].tokens)
        elif kind == "meta":
            result.append(units[i].text)
        # sticky units are emitted lazily, just before their first match.
    return result


def _http_flow_direction(tokens: list[str]) -> str:
    """Return request/response when flow selects exactly one HTTP direction."""
    for token in tokens:
        if _kw(token) != "flow":
            continue
        value = token.split(":", 1)[1] if ":" in token else ""
        directions = {
            part.strip().lower()
            for part in value.split(",")
            if part.strip()
        }
        to_server = "to_server" in directions
        to_client = "to_client" in directions
        if to_server and not to_client:
            return "request"
        if to_client and not to_server:
            return "response"
        return ""
    return ""


def _adjust_sticky_semantics(units: list[_Unit], flow_direction: str = "") -> list[str]:
    """Apply deterministic buffer substitutions required by Suricata semantics."""
    notes: list[str] = []
    active_sticky = ""
    active_matches: list[_Unit] = []

    directional_header_buffer = {
        "request": "http.request_header",
        "response": "http.response_header",
    }.get(flow_direction)
    if directional_header_buffer:
        rewrote_header_buffer = False
        for unit in units:
            if unit.kind == "sticky" and unit.text == "http.header":
                unit.text = directional_header_buffer
                rewrote_header_buffer = True
        if rewrote_header_buffer:
            notes.append(
                "[HEADER_BUFFER_REWRITTEN] directional flow changed "
                f"http.header to {directional_header_buffer}"
            )

    def flush() -> None:
        if not active_sticky or not active_matches:
            return
        if active_sticky == "http.uri":
            combined = " ".join(
                token for unit in active_matches for token in unit.tokens
            )
            encoding_sensitive = re.search(
                r"%(?:[0-9A-Fa-f]{2}|[0-9A-Fa-f]\[[0-9A-Fa-f]{2}\]|"
                r"\[[0-9A-Fa-f]{2}\])|\.\./|\\x25",
                combined,
                re.IGNORECASE,
            )
            if encoding_sensitive:
                for unit in units:
                    if unit.kind == "sticky" and unit.text == "http.uri":
                        unit.text = "http.uri.raw"
                notes.append(
                    "[URI_BUFFER_REWRITTEN] encoding-sensitive URI match "
                    "changed from http.uri to http.uri.raw"
                )
        elif active_sticky in {"http.host", "http.host.raw"}:
            for unit in active_matches:
                unit.tokens = [
                    token for token in unit.tokens
                    if _kw(token) != "nocase"
                ]
            notes.append(
                "[HOST_NOCASE_REMOVED] http.host is normalized to lowercase; "
                "removed redundant nocase"
            )

    for unit in units:
        if unit.kind == "sticky":
            flush()
            active_sticky = unit.text
            active_matches = []
        elif unit.kind == "match" and active_sticky:
            active_matches.append(unit)
    flush()
    return notes


def _adjust_transport_flow(header: str, tokens: list[str]) -> list[str]:
    """Use stateless flow semantics for UDP signatures."""
    if not re.match(r"^alert\s+udp\s+", header, re.IGNORECASE):
        return []
    for index, token in enumerate(tokens):
        if _kw(token) == "flow":
            if token.strip().lower() != "flow:stateless":
                tokens[index] = "flow:stateless"
                return [
                    "[FLOW_REWRITTEN] UDP rules require flow:stateless; "
                    "removed connection-oriented flow semantics"
                ]
            return []
    tokens.insert(0, "flow:stateless")
    return [
        "[FLOW_REWRITTEN] added flow:stateless to UDP rule"
    ]


@dataclass
class PrevalidateResult:
    """Structured result of pre-validating a single Suricata rule.

    ``pass`` is True when the rule has no unknown keywords and no unescaped
    ``;`` inside content values.  ``rewritten`` is the sticky-buffer-first,
    deduplicated form that should be sent to the Suricata compiler.  ``defects``
    lists human-readable ``[UNKNOWN_KEYWORD]`` / ``[BAD_CONTENT_CHARS]`` messages
    for the LLM to fix in the next iteration.  ``original`` is the verbatim
    input rule (before any rewrite).
    """
    pass_: bool
    rewritten: str
    defects: list[str]
    original: str


def normalize_rule(rule_text: str) -> tuple[str, list[str]]:
    """Rewrite a single Suricata rule into sticky-buffer-first, deduplicated form.

    Returns ``(normalized_rule, defects)`` where ``defects`` lists any unknown
    keywords detected during parsing (each prefixed with ``[UNKNOWN_KEYWORD]``).
    An unchanged rule with no defects means the rule was already valid.
    """
    rule = _strip_markdown(rule_text)
    defects: list[str] = []
    if not rule:
        return rule_text, defects
    header, options = _split_header_options(rule)
    if options is None:
        return rule_text, defects
    tokens = _split_options(options)
    if not tokens:
        return rule_text, defects
    for token in tokens:
        if not _known_option(token):
            defects.append(f"[UNKNOWN_KEYWORD] '{_sanitized(_kw(token))}' is not a recognized Suricata keyword")
        
        # Detect ';' inside content values — Suricata treats ';' as the
        # option terminator, even inside double quotes, and will break parsing.
        # Must be hex-escaped as |3b|.
        if token.startswith(("content:", "!content:")):
            m = re.match(r'(?:!)?content\s*:\s*"([^"]*)"', token)
            if m and ";" in m.group(1):
                defects.append(
                    "[BAD_CONTENT_CHARS] content contains ';' which will break "
                    "Suricata parsing — use hex escape |3b| for ';'"
                )
        
    defects.extend(_adjust_transport_flow(header, tokens))
    units = _build_units(tokens)
    defects.extend(_adjust_sticky_semantics(units, _http_flow_direction(tokens)))
    new_tokens = _reorder_units(units)
    if not new_tokens:
        return rule_text, defects
    header = " ".join(header.split())
    return f"{header} ({'; '.join(new_tokens)};)", defects


def prevalidate_single(rule: str) -> PrevalidateResult:
    """Validate and normalize a single rule, returning a structured result.

    Used by the planner to gate compilation: when ``pass_`` is False the rule
    must be fed back to the LLM for repair (``defects`` tells it what to fix);
    when ``pass_`` is True the planner uses ``rewritten`` verbatim as the rule
    text sent to the Suricata compiler.
    """
    rewritten, defects = normalize_rule(rule)
    return PrevalidateResult(
        pass_=not any(
            defect.startswith(("[UNKNOWN_KEYWORD]", "[BAD_CONTENT_CHARS]"))
            for defect in defects
        ),
        rewritten=rewritten,
        defects=defects,
        original=rule,
    )


def prevalidate_batch(rules: list[str]) -> list[PrevalidateResult]:
    """Validate and normalize a list of rules, returning one result per rule."""
    return [prevalidate_single(rule) for rule in rules]


"""
DEPRECATED — the planner now calls prevalidate_batch instead.
Kept only so existing callers that import it (e.g. tests) do not break.
Prefer ``prevalidate_single`` / ``prevalidate_batch`` which return a
structured ``PrevalidateResult``.

def prevalidate_rule(rule: str) -> str:
    rewritten, unknown_keywords = normalize_rule(rule)
    if unknown_keywords:
        return (
            "rewritten_rule: " + rewritten + "\n"
            "unknown_keywords: " + "; ".join(dict.fromkeys(unknown_keywords))
        )
    return rewritten
"""
