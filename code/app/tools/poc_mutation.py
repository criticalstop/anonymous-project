"""Deterministic mutation contracts and validation for semantic PoC variants.

The generation agent selects one skill by its applicability description. The
controller maps that trusted skill name to a fixed, versioned operator, then
uses the operator contract to validate the generated source and captured
traffic without making semantic applicability decisions itself.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from app.models import PocMutationOperator, PocMutationSpec


POC_MUTATION_OPERATOR_BY_SKILL: dict[str, PocMutationOperator] = {
    "sql-case": PocMutationOperator.sql_case,
    "xss-case": PocMutationOperator.xss_case,
    "windows-case": PocMutationOperator.windows_case,
    "http-percent-encode": PocMutationOperator.http_percent_encode,
    "form-space-encoding": PocMutationOperator.form_space_encoding,
    "query-parameter-reorder": PocMutationOperator.query_parameter_reorder,
    "form-parameter-reorder": PocMutationOperator.form_parameter_reorder,
    "json-key-reorder": PocMutationOperator.json_key_reorder,
    "json-whitespace": PocMutationOperator.json_whitespace,
    "case-whitespace-combined": PocMutationOperator.case_whitespace_combined,
}


def mutation_spec_from_skill(skill_name: str) -> PocMutationSpec | None:
    """Build the deterministic runtime contract for an agent-selected skill.

    This performs no applicability analysis. It only maps a trusted catalog
    entry to the operator used by capture validation and the independent judge.
    """
    operator = POC_MUTATION_OPERATOR_BY_SKILL.get(skill_name)
    if operator is None:
        return None
    return PocMutationSpec(
        spec_id=f"MUT-{operator.value.upper()}-v1",
        operator=operator,
        operator_version="v1",
        description=f"Agent-selected {operator.value} semantic-equivalence mutation.",
    )


_SQL_RE = re.compile(
    r"\b(?:UNION\s+(?:ALL\s+)?SELECT|SELECT\b.+\bFROM|INSERT\s+INTO|"
    r"UPDATE\b.+\bSET|DELETE\s+FROM|DROP\s+TABLE|INFORMATION_SCHEMA|"
    r"SLEEP\s*\(|BENCHMARK\s*\(|OR\s+['\"]?1['\"]?\s*=\s*['\"]?1|"
    r"AND\s+['\"]?1['\"]?\s*=\s*['\"]?1)\b",
    re.IGNORECASE | re.DOTALL,
)
_XSS_RE = re.compile(
    r"<\s*/?\s*(?:script|img|svg|iframe|body|details|input)\b|"
    r"\bon(?:error|load|click|focus|mouseover)\s*=|"
    r"javascript\s*:",
    re.IGNORECASE,
)
_WINDOWS_RE = re.compile(
    r"\b(?:cmd(?:\.exe)?\s*/c|powershell(?:\.exe)?|pwsh|certutil|"
    r"whoami|ipconfig|systeminfo|tasklist|net\s+user|"
    r"type\s+[A-Za-z]:\\|copy\s+.+[A-Za-z]:\\)",
    re.IGNORECASE,
)

_REQUEST_LINE_RE = re.compile(
    r"(?m)\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)\s+(\S+)\s+HTTP/\d(?:\.\d)?"
)
_REQUEST_METHODS = {
    "get", "post", "put", "patch", "delete", "head", "options", "request",
}
_FORM_CONTENT_TYPES = {
    "application/x-www-form-urlencoded",
    "multipart/form-data",
}
_JSON_CONTENT_TYPES = {
    "application/json",
    "application/ld+json",
    "application/problem+json",
}
_HTTP_ENCODABLE_ATTACK_CHARS_RE = re.compile(r"""[\s'"<>(){}\[\];:/\\`|]""")


@dataclass
class _CapturedRequest:
    method: str
    path: str
    headers: str = ""
    body: str = ""


@dataclass
class _MutationContext:
    source_literals: list[Any] = field(default_factory=list)
    query_parts: list[str] = field(default_factory=list)
    form_parts: list[str] = field(default_factory=list)
    json_parts: list[str] = field(default_factory=list)
    captured_requests: list[_CapturedRequest] = field(default_factory=list)

    @property
    def all_payload_text(self) -> str:
        chunks = [str(value) for value in self.source_literals]
        chunks.extend(
            f"{request.path}\n{request.headers}\n{request.body}"
            for request in self.captured_requests
        )
        return "\n".join(chunks)


def _safe_json_loads(value: str) -> Any:
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return None


def _decode_bytes(value: bytes) -> str:
    return value.decode("utf-8", errors="ignore")


def _resolve_literal_node(
    node: ast.AST | None,
    assignments: dict[str, ast.AST],
    *,
    depth: int = 0,
) -> ast.AST | None:
    if isinstance(node, ast.Name) and depth < 8:
        assigned = assignments.get(node.id)
        if assigned is not None:
            return _resolve_literal_node(assigned, assignments, depth=depth + 1)
    return node


def _string_value(
    node: ast.AST | None,
    assignments: dict[str, ast.AST] | None = None,
) -> str | None:
    node = _resolve_literal_node(node, assignments or {})
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return _decode_bytes(node.value) if isinstance(node.value, bytes) else node.value
    return None


def _literal_value(
    node: ast.AST | None,
    assignments: dict[str, ast.AST],
) -> Any:
    node = _resolve_literal_node(node, assignments)
    if node is None:
        return None
    try:
        value = ast.literal_eval(node)
    except (ValueError, TypeError):
        return None
    return value


def _literal_dict(
    node: ast.AST,
    assignments: dict[str, ast.AST] | None = None,
) -> dict[str, Any] | None:
    resolved = _resolve_literal_node(node, assignments or {})
    if not isinstance(resolved, ast.Dict):
        value = _literal_value(resolved, {})
        return value if isinstance(value, dict) else None
    mapping: dict[str, Any] = {}
    for key_node, value_node in zip(resolved.keys, resolved.values):
        key = _string_value(key_node, assignments or {})
        if key is None:
            return None
        value = _string_value(value_node, assignments or {})
        if value is None:
            try:
                value = ast.literal_eval(value_node)
            except (ValueError, TypeError):
                value = "<dynamic>"
        mapping[key] = value
    return mapping


def _parse_capture(capture_text: str) -> list[_CapturedRequest]:
    matches = list(_REQUEST_LINE_RE.finditer(capture_text))
    requests: list[_CapturedRequest] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(capture_text)
        block = capture_text[match.end():end]
        header_text, separator, body = block.partition("\r\n\r\n")
        if not separator:
            header_text, separator, body = block.partition("\n\n")
        requests.append(
            _CapturedRequest(
                method=match.group(1).upper(),
                path=match.group(2),
                headers=header_text.strip(),
                body=body.strip() if separator else "",
            )
        )
    return requests


def _content_type(headers: str) -> str:
    match = re.search(
        r"(?im)^content-type\s*:\s*([^;\r\n]+)",
        headers or "",
    )
    return match.group(1).strip().lower() if match else ""


def _append_json_part(parts: list[str], value: Any) -> None:
    if isinstance(value, (dict, list)):
        parts.append(json.dumps(value))


def _analyze_source_ast(source: str) -> _MutationContext:
    context = _MutationContext()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return context

    literal_assignments: dict[str, ast.AST] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            literal_assignments[node.targets[0].id] = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            literal_assignments[node.target.id] = node.value

    context.source_literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, (str, bytes))
    ]

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function_name = ""
        if isinstance(node.func, ast.Attribute):
            function_name = node.func.attr.lower()
        elif isinstance(node.func, ast.Name):
            function_name = node.func.id.lower()
        if function_name not in _REQUEST_METHODS:
            continue

        keywords = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg}
        url_node = keywords.get("url")
        if url_node is None and node.args and function_name != "request":
            url_node = node.args[0]
        elif url_node is None and function_name == "request" and len(node.args) > 1:
            url_node = node.args[1]
        url = _string_value(url_node, literal_assignments) if url_node is not None else None
        if url:
            query = urlsplit(url).query
            if query:
                context.query_parts.append(query)
        params_node = keywords.get("params")
        params_dict = (
            _literal_dict(params_node, literal_assignments)
            if params_node is not None
            else None
        )
        if params_dict:
            context.query_parts.append(
                "&".join(f"{key}={value}" for key, value in params_dict.items())
            )
        elif params_node is not None:
            params_text = _string_value(params_node, literal_assignments)
            if params_text:
                context.query_parts.append(params_text)

        json_node = keywords.get("json")
        json_dict = (
            _literal_dict(json_node, literal_assignments)
            if json_node is not None
            else None
        )
        if json_dict is not None:
            _append_json_part(context.json_parts, json_dict)
        else:
            json_value = _literal_value(json_node, literal_assignments)
            _append_json_part(context.json_parts, json_value)

        data_node = keywords.get("data")
        data_dict = (
            _literal_dict(data_node, literal_assignments)
            if data_node is not None
            else None
        )
        if data_dict:
            context.form_parts.append(
                "&".join(f"{key}={value}" for key, value in data_dict.items())
            )
        elif data_node is not None:
            data_text = _string_value(data_node, literal_assignments)
            if data_text:
                parsed_json = _safe_json_loads(data_text)
                if isinstance(parsed_json, (dict, list)):
                    context.json_parts.append(data_text)
                elif "=" in data_text:
                    context.form_parts.append(data_text)

    for literal in context.source_literals:
        text = _decode_bytes(literal) if isinstance(literal, bytes) else literal
        if not text:
            continue
        if "?" in text and ("://" in text or text.startswith("/")):
            query = urlsplit(text).query
            if query and "=" in query:
                context.query_parts.append(query)
        parsed_json = _safe_json_loads(text)
        if isinstance(parsed_json, (dict, list)):
            context.json_parts.append(text)
    return context


def _merge_capture_context(context: _MutationContext, capture_text: str) -> None:
    context.captured_requests = _parse_capture(capture_text)
    for request in context.captured_requests:
        query = urlsplit(request.path).query
        if query:
            context.query_parts.append(query)
        content_type = _content_type(request.headers)
        body = request.body
        if not body:
            continue
        if content_type in _JSON_CONTENT_TYPES or body.lstrip().startswith(("{", "[")):
            if isinstance(_safe_json_loads(body), (dict, list)):
                context.json_parts.append(body)
        elif content_type in _FORM_CONTENT_TYPES or "=" in body:
            context.form_parts.append(body)


def _build_context(source: str, captured_payload: str) -> _MutationContext:
    context = _analyze_source_ast(source)
    _merge_capture_context(context, captured_payload or "")
    return context


def _first_match(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    return match.group(0) if match else ""


def _has_reorderable_pairs(value: str, *, query: bool) -> bool:
    text = urlsplit(value).query if query and "?" in value else value
    if not text:
        return False
    pairs = parse_qsl(text, keep_blank_values=True)
    keys = [key for key, _ in pairs]
    return len(keys) >= 2 and len(keys) == len(set(keys))


def _has_hex_char_payload(value: str) -> bool:
    for key, item in parse_qsl(value, keep_blank_values=True):
        # parse_qsl decodes one representation layer (for example %25 -> % and
        # %7B -> {). The remaining syntax characters identify attack bytes
        # whose equivalent percent-encoded representation can be tested.
        if _HTTP_ENCODABLE_ATTACK_CHARS_RE.search(f"{key}{item}"):
            return True
    return False


def _json_objects(parts: list[str]) -> list[Any]:
    values: list[Any] = []
    for part in parts:
        value = _safe_json_loads(part)
        if isinstance(value, (dict, list)):
            values.append(value)
    return values


def _has_reorderable_json_dict(value: Any) -> bool:
    if isinstance(value, dict):
        if len(value) >= 2 and len(value) == len(set(value)):
            return True
        return any(_has_reorderable_json_dict(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_reorderable_json_dict(item) for item in value)
    return False


def _make_spec(
    operator: PocMutationOperator,
    description: str,
    target_location: str,
    required_fragments: list[str],
    applicability_reason: str,
) -> PocMutationSpec:
    return PocMutationSpec(
        spec_id=f"MUT-{operator.value.upper()}-v1",
        operator=operator,
        operator_version="v1",
        description=description,
        target_location=target_location,
        required_fragments=list(dict.fromkeys(item for item in required_fragments if item)),
        applicability_reason=applicability_reason,
    )


def analyze_poc_mutation_specs(
    source: str,
    captured_payload: str = "",
    cve_description: str = "",
) -> list[PocMutationSpec]:
    """Return all applicable fixed mutation specs for the original PoC.

    Applicability is derived from parsed Python request calls, captured HTTP
    requests, body content type/shape, and concrete attack tokens. The count is
    intentionally dynamic: every eligible operator is returned once and
    ineligible operators are omitted.
    """

    context = _build_context(source, captured_payload)
    text = context.all_payload_text
    specs: list[PocMutationSpec] = []

    sql_token = _first_match(_SQL_RE, text)
    xss_token = _first_match(_XSS_RE, text)
    windows_token = _first_match(_WINDOWS_RE, text)
    if sql_token:
        specs.append(
            _make_spec(
                PocMutationOperator.sql_case,
                "Change only the letter case of SQL keywords or keywords inside the attack payload.",
                "SQL attack literal in the PoC",
                [sql_token],
                "The source or captured request contains a concrete SQL injection construct.",
            )
        )
    if xss_token:
        specs.append(
            _make_spec(
                PocMutationOperator.xss_case,
                "Change only the letter case of an HTML tag, event handler, or javascript scheme.",
                "XSS attack literal in the PoC",
                [xss_token],
                "The source or captured request contains markup whose token casing is not semantically significant.",
            )
        )
    if windows_token:
        specs.append(
            _make_spec(
                PocMutationOperator.windows_case,
                "Change only the letter case of Windows command names or command arguments that are case-insensitive.",
                "Windows command literal in the PoC",
                [windows_token],
                "The source or captured request contains a Windows command construct.",
            )
        )

    query_with_attack_chars = next(
        (part for part in context.query_parts if _has_hex_char_payload(part)),
        "",
    )
    form_with_attack_chars = next(
        (part for part in context.form_parts if _has_hex_char_payload(part)),
        "",
    )
    if query_with_attack_chars or form_with_attack_chars:
        target = "query parameter" if query_with_attack_chars else "form parameter"
        fragment = query_with_attack_chars or form_with_attack_chars
        specs.append(
            _make_spec(
                PocMutationOperator.http_percent_encode,
                "Percent-encode one non-reserved attack character or a space exactly once in the selected HTTP parameter.",
                target,
                [fragment],
                "An HTTP parameter contains bytes for which percent-encoding is parser-equivalent.",
            )
        )

    form_with_spaces = next(
        (
            part
            for part in context.form_parts
            if " " in part or "+" in part or "%20" in part.upper()
        ),
        "",
    )
    if form_with_spaces:
        specs.append(
            _make_spec(
                PocMutationOperator.form_space_encoding,
                "Represent spaces in an application/x-www-form-urlencoded body using '+' instead of '%20', or '%20' instead of '+'.",
                "form body",
                [form_with_spaces],
                "A form-encoded body contains a space representation accepted by normal form decoders.",
            )
        )

    reorderable_query = next(
        (part for part in context.query_parts if _has_reorderable_pairs(part, query=True)),
        "",
    )
    if reorderable_query:
        specs.append(
            _make_spec(
                PocMutationOperator.query_parameter_reorder,
                "Reverse the order of all query parameters without renaming them or changing their values.",
                "query string",
                [reorderable_query],
                "The query has at least two unique keys, so parameter order can be changed without duplicate-key ambiguity.",
            )
        )

    reorderable_form = next(
        (part for part in context.form_parts if _has_reorderable_pairs(part, query=False)),
        "",
    )
    if reorderable_form:
        specs.append(
            _make_spec(
                PocMutationOperator.form_parameter_reorder,
                "Reverse the order of all form fields without renaming them or changing their values.",
                "form body",
                [reorderable_form],
                "The form has at least two unique keys, so field order can be changed without duplicate-key ambiguity.",
            )
        )

    json_values = _json_objects(context.json_parts)
    if any(_has_reorderable_json_dict(value) for value in json_values):
        specs.append(
            _make_spec(
                PocMutationOperator.json_key_reorder,
                "Reverse the order of keys in a sibling JSON object that has at least two unique keys; do not change values.",
                "JSON body",
                context.json_parts,
                "At least one JSON object has two or more unique sibling keys.",
            )
        )
    if json_values:
        specs.append(
            _make_spec(
                PocMutationOperator.json_whitespace,
                "Change only legal JSON whitespace or indentation while preserving key order and values.",
                "JSON body",
                context.json_parts,
                "A syntactically valid JSON object or array is present in the source or captured traffic.",
            )
        )
    if (sql_token or xss_token or windows_token) and json_values:
        case_token = sql_token or xss_token or windows_token
        specs.append(
            _make_spec(
                PocMutationOperator.case_whitespace_combined,
                "Apply only the already-applicable case toggle and legal JSON whitespace changes in the same complete PoC.",
                "case-sensitive attack token plus JSON body",
                [case_token, *context.json_parts],
                "Both a case-insensitive attack token and a JSON body are present.",
            )
        )
    return specs


def _canonical_capture_path(path: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    parsed = urlsplit(path)
    normalized_path = unquote(parsed.path or "/")
    query_pairs = tuple(
        sorted((key, unquote_plus(value)) for key, value in parse_qsl(parsed.query, keep_blank_values=True))
    )
    return normalized_path, query_pairs


def verify_capture_invariants(
    original_capture: str,
    variant_capture: str,
    spec: PocMutationSpec,
) -> tuple[bool, str]:
    """Reject variants that change request count, methods, or target routes."""

    original_requests = _parse_capture(original_capture)
    variant_requests = _parse_capture(variant_capture)
    if not original_requests:
        return True, "original capture had no parseable HTTP request; route checks skipped"
    if not variant_requests:
        return False, "variant capture had no parseable HTTP request"
    if len(original_requests) != len(variant_requests):
        return False, "variant changed the number of HTTP requests"
    if [item.method for item in original_requests] != [item.method for item in variant_requests]:
        return False, "variant changed HTTP request methods or their order"
    for original, variant in zip(original_requests, variant_requests):
        original_path, original_query = _canonical_capture_path(original.path)
        variant_path, variant_query = _canonical_capture_path(variant.path)
        if original_path != variant_path:
            return False, "variant changed the normalized request path"
        if spec.operator in {
            PocMutationOperator.query_parameter_reorder,
            PocMutationOperator.http_percent_encode,
        }:
            if original_query != variant_query:
                return False, "variant changed query parameter values under semantic normalization"
        else:
            original_keys = [key for key, _ in original_query]
            variant_keys = [key for key, _ in variant_query]
            if original_keys != variant_keys:
                return False, "variant changed query parameter names or their order"
    return True, ""
