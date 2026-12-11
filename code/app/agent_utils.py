from __future__ import annotations

import ast
import asyncio
import json
import logging
import re
import types
from typing import Any, Callable, TypeVar, Union

from pydantic import ValidationError
from pydantic_ai import Agent, RunContext
from pydantic_ai.exceptions import ModelAPIError, ModelRetry, UsageLimitExceeded
from pydantic_ai.usage import UsageLimits
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
    before_sleep_log,
)

from app.config import settings
from app.logging_utils import log_stage, record_token_usage

logger = logging.getLogger("poc2rule")

M = TypeVar("M")
_UNPARSED = object()


def _parse_literal_prefix(text: str, start: int) -> tuple[Any, int]:
    while start < len(text) and text[start].isspace():
        start += 1
    if start >= len(text):
        return _UNPARSED, start

    opening = text[start]
    if opening in ("'", '"'):
        quote = opening
        escaped = False
        index = start + 1
        while index < len(text):
            char = text[index]
            if char == quote and not escaped:
                literal = text[start:index + 1]
                try:
                    return ast.literal_eval(literal), index + 1
                except (SyntaxError, ValueError):
                    return _UNPARSED, index + 1
            if char == "\\" and not escaped:
                escaped = True
            else:
                escaped = False
            index += 1
        return _UNPARSED, start

    if opening in ("[", "{"):
        closing = "]" if opening == "[" else "}"
        depth = 0
        quote = ""
        escaped = False
        for index in range(start, len(text)):
            char = text[index]
            if quote:
                if char == quote and not escaped:
                    quote = ""
                if char == "\\" and not escaped:
                    escaped = True
                else:
                    escaped = False
                continue
            if char in ("'", '"'):
                quote = char
            elif char == opening:
                depth += 1
            elif char == closing:
                depth -= 1
                if depth == 0:
                    literal = text[start:index + 1]
                    try:
                        return ast.literal_eval(literal), index + 1
                    except (SyntaxError, ValueError):
                        try:
                            return json.loads(literal), index + 1
                        except json.JSONDecodeError:
                            return _UNPARSED, index + 1
        return _UNPARSED, start

    word = re.match(
        r"(True|False|None|true|false|null|-?\d+(?:\.\d+)?)\b",
        text[start:],
    )
    if not word:
        return _UNPARSED, start
    raw = word.group(1)
    end = start + len(raw)
    if raw in ("True", "true"):
        return True, end
    if raw in ("False", "false"):
        return False, end
    if raw in ("None", "null"):
        return None, end
    return int(raw) if re.fullmatch(r"-?\d+", raw) else float(raw), end


def parse_key_value_output(
    output: str,
    keys: set[str] | frozenset[str],
) -> dict[str, Any]:
    """Parse top-level ``key=value`` / ``key: value`` agent output.

    Some OpenAI-compatible local models return a Python-style assignment stream
    even when local JSON string output is enabled. This parser accepts only
    explicitly allowed schema keys and literal values, avoiding arbitrary code
    evaluation.
    """
    parsed: dict[str, Any] = {}
    for key in keys:
        pattern = re.compile(
            rf"(?<![A-Za-z0-9_]){re.escape(key)}\s*[:=]\s*"
        )
        for match in pattern.finditer(output):
            value, _ = _parse_literal_prefix(output, match.end())
            if value is not _UNPARSED:
                parsed[key] = value
                break
    return parsed


def parse_literal_output(output: str) -> Any:
    """Parse JSON or Python-literal agent output without evaluating code."""
    text = output.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:
        return ast.literal_eval(text)
    except (SyntaxError, ValueError):
        pass
    for marker in ("[", "{"):
        start = text.find(marker)
        if start < 0:
            continue
        value, _ = _parse_literal_prefix(text, start)
        if value is not _UNPARSED:
            return value
    return _UNPARSED


def _default_retry_decorator():
    return retry(
        retry=retry_if_exception_type((ModelAPIError, UsageLimitExceeded)),
        stop=stop_after_attempt(max(1, settings.llm_network_max_retries)),
        wait=wait_exponential(multiplier=2, min=2, max=30),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )


def _agent_display_name(agent: Agent, agent_name: str | None) -> str:
    if agent_name:
        return agent_name
    try:
        return agent.model.model_name  # e.g. "gpt-4o" / "deepseek-chat"
    except Exception:
        return agent.model.__class__.__name__ or "agent"


async def run_with_retry(
    agent: Agent,
    prompt: str,
    *,
    agent_name: str | None = None,
    **kwargs: Any,
) -> Any:
    """Run an agent with automatic retry on ModelAPIError (timeouts, network errors).

    All extra kwargs are forwarded to agent.run(). A default tool-call budget is
    injected unless the caller already passed explicit `usage_limits` (e.g.
    mock_build_agent passes request_limit), so a single agent run can never spin
    on an unproductive deterministic tool.

    `agent_name` (optional) overrides the label recorded in token-consumption
    accounting; when omitted, the model string is used. Every completed run is
    attributed to an agent in the shared token tracker (logging_utils) and an
    `agent_run` stage line is emitted with that call's input/output token counts.
    """
    kwargs.setdefault(
        "usage_limits", UsageLimits(tool_calls_limit=settings.llm_tool_calls_limit)
    )
    name = _agent_display_name(agent, agent_name)
    decorated = _default_retry_decorator()(agent.run)
    result = await decorated(prompt, **kwargs)
    try:
        usage = result.usage
        if callable(usage):
            usage = usage()
        record_token_usage(
            name,
            input_tokens=usage.input_tokens or 0,
            output_tokens=usage.output_tokens or 0,
            cache_write_tokens=usage.cache_write_tokens or 0,
            cache_read_tokens=usage.cache_read_tokens or 0,
        )
        log_stage(
            "agent_run",
            "ok",
            input_data={
                "agent": name,
                "input_tokens": usage.input_tokens or 0,
                "output_tokens": usage.output_tokens or 0,
                "cache_write_tokens": usage.cache_write_tokens or 0,
                "cache_read_tokens": usage.cache_read_tokens or 0,
                "total_tokens": int(getattr(usage, "total_tokens", 0) or 0),
            },
            compact=True,
        )
    except Exception as exc:  # token accounting must never break the run
        logger.warning("token recording failed for agent=%s: %s", name, exc)
    return result


def local_output_type(model_cls: type) -> type:
    """LOCAL_LLM_OUTPUT_CHECK=on -> Union[Model,str]; off -> Model.

    Replaces the stale commented-out `... if "deepseek" in os.getenv(...)` guards.
    """
    if settings.local_llm_output_check:
        return Union[model_cls, str]
    return model_cls


def _classify_validation_error(err: ValidationError) -> str:
    """Classify a pydantic ValidationError.

    Both field/type errors and @model_validator(mode="after") consistency errors
    are classified as 'parse' (retryable): in every agent a ValidationError means
    the model's structured output was malformed or self-contradictory, and a
    retry with format feedback can fix it. There is no hard invariant reachable
    through an agent's output schema that a retry cannot remedy, so the old
    'semantic' (skip-retry) tier is intentionally unused.
    """
    return "parse"


async def run_output_checked(
    agent: Agent,
    prompt: str,
    *,
    agent_name: str,
    coerce: Callable[[str], tuple[Any, str] | Any],
    fallback: Callable[[str], Any],
    output_validator: Callable[[RunContext, Any], Any] | None = None,
    max_retries: int | None = None,
    **run_kwargs: Any,
) -> Any:
    """Run agent with LOCAL_LLM_OUTPUT_CHECK-aware output coercion and retry.

    Strategy:
    - OFF  (strict mode): output is already a pydantic Model — optionally run
      output_validator, then return.
    - ON   (local mode): output is a str; coerce it.
        - coerce returns (model, 'ok'): model validated successfully → optionally run
          output_validator, return model.
        - coerce returns (None, _): parse/validation failed → retry with format
          feedback (all ValidationErrors are retryable; the model can fix them).
        - output_validator raises ModelRetry: our retry loop handles it.
        - output_validator raises TypeError / other: log warning, skip to fallback.
    """
    max_retries = max_retries if max_retries is not None else settings.llm_max_retries
    current_prompt = prompt

    # Build a minimal stub RunContext for output_validator calls
    deps = run_kwargs.get("deps")
    stub_ctx = types.SimpleNamespace(deps=deps)

    async def _run_validator(model: Any) -> Any:
        """Apply output_validator; returns validated model or raises.

        Supports both sync and async validator functions. The validator follows
        the pydantic_ai ``@agent.output_validator`` convention: it is invoked as
        ``validator(ctx, model)`` where ``ctx`` is a minimal stub RunContext (a
        ``SimpleNamespace`` with only ``.deps`` populated) and ``model`` is the
        validated output.
        """
        if output_validator is None:
            return model
        result = output_validator(stub_ctx, model)
        if asyncio.iscoroutine(result) or asyncio.isfuture(result):
            return await result
        return result

    for attempt in range(max_retries + 1):
        result = await run_with_retry(agent, current_prompt,
                                      agent_name=agent_name, **run_kwargs)
        output = result.output

        if not isinstance(output, str):
            # Strict mode (LOCAL_LLM_OUTPUT_CHECK=off): pydantic_ai already
            # coerced output to a Model. Run output_validator here too so the
            # same retry loop serves both modes.
            model = output
        else:
            # LOCAL mode: output is a str — try to coerce
            coerced = coerce(output)

            if isinstance(coerced, tuple):
                model, _ = coerced
            else:
                # Backward-compat: coerce returns bare Model or None
                model = coerced

            if model is None:
                # Coercion failed — a parse/validation failure the model can fix
                if attempt == max_retries:
                    log_stage(f"agent_{agent_name}_output_retry_exhausted", "warn",
                              {"max_retries": max_retries, "output_prefix": output[:300]})
                    return fallback(output)

                log_stage(f"agent_{agent_name}_output_retry", "warn",
                          {"attempt": attempt + 1, "max_retries": max_retries,
                           "output_prefix": output[:300]})
                current_prompt = (
                    prompt +
                    "\n\n[output-format-warning] your previous structured output failed to parse as JSON "
                    "matching the schema. Return ONLY a single JSON object strictly matching the schema. "
                    f"Raw output was:\n{output[:2000]}"
                )
                continue

        # --- Run output_validator (applies in BOTH strict and LOCAL modes) ---
        if output_validator is not None:
            try:
                model = await _run_validator(model)
            except ModelRetry as exc:
                if attempt == max_retries:
                    log_stage(f"agent_{agent_name}_output_retry_exhausted", "warn",
                              {"reason": "output_validator ModelRetry exhausted",
                               "output_prefix": str(output)[:300]})
                    return fallback(output if isinstance(output, str) else output.model_dump_json())
                log_stage(f"agent_{agent_name}_output_retry", "warn",
                          {"attempt": attempt + 1, "max_retries": max_retries,
                           "reason": "output_validator ModelRetry",
                           "validator_error": str(exc)[:1000],
                           "output_prefix": str(output)[:300]})
                current_prompt = (
                    prompt +
                    f"\n\n[output-format-warning] {str(exc) or 'output rejected by validator'}"
                )
                continue
            except (TypeError, AttributeError, ValidationError):
                # Validator couldn't handle the model — fall back rather than
                # returning an unvalidated object the caller can't trust.
                log_stage(f"agent_{agent_name}_output_retry_exhausted", "warn",
                          {"reason": "output_validator TypeError/ValidationError",
                           "output_prefix": str(output)[:300]})
                raw = output if isinstance(output, str) else output.model_dump_json()
                return fallback(raw)
        return model

    # Should not reach here, but satisfy the type checker
    raise AssertionError("unreachable")
