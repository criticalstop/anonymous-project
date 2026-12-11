from __future__ import annotations

import difflib
from typing import Dict

from pydantic_ai import RunContext

from app.logging_utils import log_stage


SURICATA_KEYWORDS_DB: Dict[str, str] = {
    # ==================== HTTP 粘性缓冲区（请求/响应字段） ====================
    "http.uri": "Sticky buffer. Matches normalized HTTP URI (To match raw un-normalized uri, use http.uri.raw). Usage: `http.uri; content:\"/admin\";`",
    "http.uri.raw": "Sticky buffer. Matches raw HTTP URI without normalization (To match normalized uri, use http.uri). Usage: `http.uri.raw; content:\"/admin\";`",
    "http.method": "Sticky buffer. Matches HTTP method. Usage: `http.method; content:\"POST\";`",
    "http.request_body": "Sticky buffer. Matches HTTP request body. Usage: `http.request_body; content:\"user=admin\";`",
    "http.response_body": "Sticky buffer. Matches HTTP response body. Usage: `http.response_body; content:\"error\";`",
    "http.user_agent": "Sticky buffer. Matches User-Agent header. Usage: `http.user_agent; content:\"Mozilla\";`",
    "http.referer": "Sticky buffer. Matches Referer header. Usage: `http.referer; content:\"example.com\";`",
    "http.host": "Sticky buffer. Matches normalized Host header (lowercase). Usage: `http.host; content:\"example.com\";`",
    "http.host.raw": "Sticky buffer. Matches raw Host header without normalization. Usage: `http.host.raw; content:\"Example.com\";`",
    "http.cookie": "Sticky buffer. Matches the extracted Cookie request field or Set-Cookie response field. Use this buffer for cookie values; `http.header` does not contain Cookie/Set-Cookie data. Usage: `http.cookie; content:\"sessionid=123\";`",
    "http.content_type": "Sticky buffer. Matches Content-Type header. Usage: `http.content_type; content:\"application/json\";`",
    "http.content_len": "Sticky buffer. Matches Content-Length header (string). Usage: `http.content_len; content:\"100\";`",
    "http.connection": "Sticky buffer. Matches Connection header. Usage: `http.connection; content:\"close\";`",
    "http.stat_code": "Sticky buffer. Matches HTTP status code (response). Usage: `http.stat_code; content:\"200\";`",
    "http.stat_msg": "Sticky buffer. Matches HTTP status message (e.g., OK). Usage: `http.stat_msg; content:\"OK\";`",
    "http.protocol": "Sticky buffer. Matches protocol version. Usage: `http.protocol; content:\"HTTP/1.1\";`",
    "http.request_line": "Sticky buffer. Matches full request line. Usage: `http.request_line; content:\"GET /index.html HTTP/1.1\";`",
    "http.response_line": "Sticky buffer. Matches full response line. Usage: `http.response_line; content:\"HTTP/1.1 200 OK\";`",
    "http.start": "Sticky buffer. Matches request/response start (line + headers). Usage: `http.start; content:\"POST / HTTP/1.1\";`",
    "http.header": "Sticky buffer. Matches HTTP headers in either direction, but Cookie and Set-Cookie are extracted separately and are NOT present in this buffer. Use `http.cookie` for cookie values. Prefer `http.request_header` for to_server flow or `http.response_header` for to_client flow. Usage: `http.header; content:\"Host: example.com\";`",
    "http.header.raw": "Sticky buffer. Matches raw HTTP headers. Usage: `http.header.raw; content:\"Host: example.com\";`",
    "http.request_header": "Sticky buffer. Matches request headers. Preferred over http.header when flow is to_server. Usage: `http.request_header; content:\"User-Agent: curl\";`",
    "http.response_header": "Sticky buffer. Matches response headers. Preferred over http.header when flow is to_client. Usage: `http.response_header; content:\"Server: nginx\";`",
    "file.data": "Sticky buffer. Matches file content extracted from HTTP, SMTP, etc. Usage: `file.data; content:\"malicious\";`",
    "pkt_data": "Reset previous sticky buffers for following payload keywords until another sticky buffer appears.  Usage: `http.method; content:\"POST\"; pkt_data; content:\"sth else\";`",

    # ==================== 内容修饰符（控制匹配位置） ====================
    "nocase": "Modifier. Makes preceding content match case-insensitive. Must follow a content. Usage: `content:\"admin\"; nocase;`",
    "depth": "Modifier. Absolute limit: only search first N bytes from buffer start. Usage: `content:\"abc\"; depth:10;`",
    "offset": "Modifier. Absolute offset: start searching from the Nth byte. Usage: `content:\"abc\"; offset:5;`",
    "distance": "Modifier. Relative distance from previous match's end. Usage: `content:\"A\"; content:\"B\"; distance:0;`",
    "within": "Modifier. Relative maximum search window from previous match's end. Usage: `content:\"A\"; content:\"B\"; within:10;`",
    "startswith": "Modifier. Anchors match at the very beginning of the buffer. Usage: `content:\"GET\"; startswith;`",
    "endswith": "Modifier. Anchors match at the very end of the buffer. Usage: `content:\".php\"; endswith;`",

    # ==================== 载荷匹配核心 ====================
    "content": "Core keyword. Searches for literal string or hex pattern in payload. Usage: `content:\"string\";`",
    "pcre": "Keyword. Performs regular expression matching on buffer. Usage: `pcre:\"/regexp/modifiers\";`",

    # ==================== 整数/缓冲区大小匹配 ====================
    "bsize": "Keyword. Matches length of current buffer. Usage: `bsize:100;` or `bsize:<200;`",
    "dsize": "Keyword. Matches size of packet payload. Usage: `dsize:100;` or `dsize:<200;`",

    # ==================== 字节提取与运算 ====================
    "byte_test": "Keyword. Extracts bytes and performs comparison against a value. Usage: `byte_test:2,>,100,0;`",
    "byte_jump": "Keyword. Jumps detection pointer by an extracted value. Usage: `byte_jump:2,0;`",
    "byte_extract": "Keyword. Extracts bytes into a variable for later use. Usage: `byte_extract:4,0,var;`",

    # ==================== 流状态与方向控制 ====================
    "flow": "Keyword. Restricts rule to certain connection states/directions. Usage: `flow:established,to_server;`",
    "flowbits": "Keyword. Sets, clears, or checks flow-wide flags. Usage: `flowbits:set,attack;` or `flowbits:isset,attack;`",
    "xbits": "Keyword. Per-IP or per-IP-pair flags with expiry. Usage: `xbits:set,bad, track ip_src, expire 3600;`",
    "stream_size": "Keyword. Matches total bytes transferred in stream. Usage: `stream_size:both,>,5000;`",

    # ==================== 性能优化（预过滤） ====================
    "fast_pattern": "Prefilter. Forces preceding content to be used as MPM pattern. Usage: `content:\"abc\"; fast_pattern;`",
    "prefilter": "Prefilter. Enables prefiltering for non-MPM keywords. Usage: `ttl:123; prefilter;`",

    # ==================== 规则基本信息（仅保留必要的标识） ====================
    "msg": "Rule option. Descriptive alert message. Usage: `msg:\"Possible SQL injection\";`",
    "classtype": "Rule option. Classification of the attack. Usage: `classtype:web-application-attack;`",
    "sid": "Rule option. Unique signature ID. Usage: `sid:1000001;`",
    "rev": "Rule option. Revision number. Usage: `rev:1;`",
}

# Per-run query memory, keyed by run_id, so a deterministic tool never spins the
# model by re-answering the same keyword within one agent run. Bounded to
# _QUERIES_STUCK_WARN entries per run, so memory stays negligible.
_queried_by_run: dict[str, dict[str, str]] = {}
_QUERIES_STUCK_WARN = 10
_QUERIES_STUCK_EXCEPTION = 15


def verify_suricata_keyword(ctx: RunContext[None], keyword: str) -> str:
    """
    Verify a Suricata rule keyword and return usage docs or close valid alternatives.
    Use this tool ONLY when fixing Suricata compile errors involving unknown keywords or modifier placement.
    Do NOT enumerate buffers/modifiers and do NOT query a keyword twice.
    """
    log_stage(
        "agent_tool_call",
        "ok",
        {
            "agent": "rule_gen",
            "skill": "compile-error-fix",
            "tool": "verify_suricata_keyword",
            "keyword": keyword,
        },
    )
    keyword_lower = keyword.strip().lower()
    run_id = ctx.run_id or "default"
    seen = _queried_by_run.setdefault(run_id, {})

    if keyword_lower in seen:
        return (
            f"[ALREADY_QUERIED] You have already queried '{keyword}' in this session,"
            f"Do not repeat queries for the same keyword."
        )

    if len(seen) >= _QUERIES_STUCK_WARN:
        return (
            f"[TOO_MANY_QUERIES] You have queried {len(seen)} distinct keywords without producing a rule, which is over-researching. "
            f"This tool is only intended to confirm specific uncertain keywords, "
            f"not to enumerate all buffers/modifiers. Please stop querying and produce the final rule directly "
            f"based on the validation feedback or false-positive-mitigation skill."
        )

    if keyword_lower in SURICATA_KEYWORDS_DB:
        result = f"usage: {SURICATA_KEYWORDS_DB[keyword_lower]}"
    else:
        similar_matches = difflib.get_close_matches(
            keyword_lower,
            list(SURICATA_KEYWORDS_DB.keys()),
            n=3,
            cutoff=0.6,
        )
        error_msg = f"[ERROR]: '{keyword_lower}' is not a valid suricata rule keyword!"
        if similar_matches:
            suggestions = ", ".join(similar_matches)
            error_msg += f"\npossible substitute keywords: {suggestions} ?"
            error_msg += "\nplease select valid keywords and rewrite the rule."
        result = error_msg

    seen[keyword_lower] = result
    return result
