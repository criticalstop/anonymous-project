from __future__ import annotations

import sys
import json
import logging
import threading
from collections import Counter, defaultdict
from contextvars import ContextVar, Token
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from pydantic_ai import RunContext, ToolDefinition
from pydantic_ai.capabilities import ValidatedToolArgs
from pydantic_ai.capabilities.hooks import Hooks
from pydantic_ai.messages import ToolCallPart

from app.exceptions import JobCancelled
from app.runtime_context import get_runtime_context


LOG_FORMAT = "%(asctime)s | %(levelname)s | %(message)s"
LOGGER_NAME = "poc2rule"
_event_sink: ContextVar[Callable[..., None] | None] = ContextVar(
    "poc2rule_job_event_sink",
    default=None,
)
_logging_lock = threading.Lock()
_file_handler: logging.FileHandler | None = None
_configured_log_path: Path | None = None
_configured_log_explicit = False


def set_job_event_sink(sink: Callable[..., None] | None) -> Token:
    return _event_sink.set(sink)


def reset_job_event_sink(token: Token) -> None:
    _event_sink.reset(token)


def setup_logging(filename) -> logging.Logger:
    global _file_handler, _configured_log_path, _configured_log_explicit

    runtime = get_runtime_context()
    explicit_log_name = bool(filename)
    runtime.logs_dir.mkdir(parents=True, exist_ok=True)

    with _logging_lock:
        logger = logging.getLogger(LOGGER_NAME)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        formatter = logging.Formatter(LOG_FORMAT)

        # log_stage() calls get_logger(None) to find the active workflow log.
        # Once app.main has selected an explicit --log-name, keep writing there
        # instead of switching to a new timestamped file on every stage.
        if (
            not filename
            and _file_handler is not None
            and _configured_log_path is not None
            and (
                _configured_log_explicit
                or _configured_log_path.is_relative_to(runtime.logs_dir.resolve())
            )
        ):
            return logger

        if not filename:
            filename = (
                f"{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.log"
                if runtime.is_legacy
                else "workflow.log"
            )
        target_path = (runtime.logs_dir / filename).resolve()

        if not any(
            isinstance(handler, logging.StreamHandler)
            and not isinstance(handler, logging.FileHandler)
            for handler in logger.handlers
        ):
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(formatter)
            logger.addHandler(console_handler)

        if _configured_log_path == target_path and _file_handler is not None:
            return logger

        if _file_handler is not None:
            logger.removeHandler(_file_handler)
            _file_handler.close()

        _file_handler = logging.FileHandler(target_path, encoding="utf-8")
        _file_handler.setFormatter(formatter)
        _configured_log_path = target_path
        _configured_log_explicit = explicit_log_name
        logger.addHandler(_file_handler)
        return logger


def get_logger(filename:str | None) -> logging.Logger:
    return setup_logging(filename)


def _compact(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data[:500]
    try:
        return json.dumps(data, ensure_ascii=False, default=str)[:1000]
    except TypeError:
        return str(data)[:1000]


def log_stage(stage: str, status: str, input_data: Any = None, output_data: Any = None, error: str | None = None,compact: bool | None = None) -> None:
    logger = get_logger(None)
    status=status.lower()
    message = (
        f"stage={stage} "
        f"input={_compact(input_data) if compact else input_data} output={_compact(output_data) if compact else output_data}"
    )
    if status=="error" or status=="err":
        logger.error("%s error=%s", message, error)
    elif status=="warn" or status=="warning":
        logger.warning(message)
    else:
        logger.info(message)
    sink = _event_sink.get()
    if sink is not None:
        try:
            sink(
                stage=stage,
                status=status,
                input_data=input_data,
                output_data=output_data,
                error=error,
            )
        except JobCancelled:
            raise
        except Exception:
            logger.exception("job event sink failed for stage=%s", stage)


_TOKEN_LOCK = threading.Lock()
# agent name -> {"calls": int, "input_tokens": int, "output_tokens": int,
#                "cache_write_tokens": int, "cache_read_tokens": int, "total_tokens": int}
_token_usage: dict[str, dict[str, int]] = defaultdict(
    lambda: Counter(
        calls=0, input_tokens=0, output_tokens=0,
        cache_write_tokens=0, cache_read_tokens=0, total_tokens=0,
    )
)
_token_usage_context: ContextVar[
    dict[str, dict[str, int]] | None
] = ContextVar("poc2rule_token_usage_context", default=None)


def set_token_usage_scope() -> Token:
    return _token_usage_context.set(defaultdict(
        lambda: Counter(
            calls=0,
            input_tokens=0,
            output_tokens=0,
            cache_write_tokens=0,
            cache_read_tokens=0,
            total_tokens=0,
        )
    ))


def reset_token_usage_scope(token: Token) -> None:
    _token_usage_context.reset(token)


def _active_token_usage() -> dict[str, dict[str, int]]:
    scoped = _token_usage_context.get()
    return _token_usage if scoped is None else scoped


def record_token_usage(
    agent_name: str,
    *,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
) -> None:
    """Accumulate one agent run's token consumption under `agent_name`.

    `total_tokens` is derived from input+output so cache tokens (which overlap
    with input/output accounting on some backends) are reported separately and
    never double-counted toward the headline figure.
    """
    with _TOKEN_LOCK:
        counter = _active_token_usage()[agent_name]
        counter["calls"] += 1
        counter["input_tokens"] += input_tokens
        counter["output_tokens"] += output_tokens
        counter["cache_write_tokens"] += cache_write_tokens
        counter["cache_read_tokens"] += cache_read_tokens
        counter["total_tokens"] += input_tokens + output_tokens


def get_token_usage() -> dict[str, dict[str, int]]:
    """Return a deep copy of the accumulated per-agent token usage."""
    with _TOKEN_LOCK:
        return {
            name: dict(counter)
            for name, counter in _active_token_usage().items()
        }


def get_token_summary() -> dict[str, Any]:
    """Aggregate all accumulated token usage into a workflow-level summary.

    Includes per-agent breakdown plus a `total` rollup (sum of per-agent
    `total_tokens`, i.e. input+output billing tokens, cache reported separately).
    """
    usage = get_token_usage()
    total = Counter(
        calls=0, input_tokens=0, output_tokens=0,
        cache_write_tokens=0, cache_read_tokens=0, total_tokens=0,
    )
    for counter in usage.values():
        for key in total:
            total[key] += counter[key]
    return {
        "per_agent": usage,
        "total": dict(total),
    }


def reset_token_usage() -> None:
    """Clear the accumulated token tracking (used at workflow start)."""
    with _TOKEN_LOCK:
        _active_token_usage().clear()


def _summarize_tool_output(tool_name: str, result: Any) -> str:
    """Per-tool short digest of a tool result for the agent_tool_call log line."""
    if tool_name == "load_skill" and isinstance(result, str):
        # GuardedSkillsToolset returns full content on success; budget/stop
        # signals start with a [TAG]. Real content starts with "# Title".
        head = result.lstrip()
        if head.startswith("["):
            return head.splitlines()[0][:200]
        title = head.splitlines()[0] if head else ""
        return f"content: {title[:120]} ({len(result)} chars)"
    if tool_name == "list_skills" and isinstance(result, dict):
        return f"{len(result)} skills: {', '.join(sorted(result))}" if result else "0 skills"
    if isinstance(result, str):
        return result[:200]
    try:
        return json.dumps(result, ensure_ascii=False, default=str)[:200]
    except TypeError:
        return str(result)[:200]


def build_tool_logging_hooks(agent_name: str) -> Hooks:
    hooks = Hooks()

    @hooks.on.after_tool_execute
    async def log_tool_result(
        ctx: RunContext[Any],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: ValidatedToolArgs,
        result: Any,
    ) -> Any:
        try:
            call_args = call.args_as_dict()
        except Exception:
            call_args = {"raw": call.args_as_json_str()}
        log_stage(
            "agent_tool_call",
            "ok",
            input_data={"agent": agent_name, "tool": call.tool_name, "args": call_args},
            output_data=_summarize_tool_output(call.tool_name, result),
            compact=True,
        )
        return result

    return hooks
