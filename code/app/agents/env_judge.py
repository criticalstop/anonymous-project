from __future__ import annotations

import json
import logging
import subprocess
import uuid
import traceback
from urllib.parse import urlparse

from pydantic import ValidationError
from pydantic_ai import Agent, UsageLimits
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.models import ModelSettings
from pydantic_ai_skills import SkillsToolset

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import build_tool_logging_hooks, log_stage
from app.models import EnvironmentJudgeInput, EnvironmentJudgeResult
from app.paths import SKILLS_ROOT

logger = logging.getLogger("poc2rule")


JUDGE_PREFIX = "poc2rule-judge-"
JUDGE_NETWORK_PREFIX = "poc2rule-"
judge_skills_toolset = SkillsToolset(directories=[str(SKILLS_ROOT / "env-judge")])


JUDGE_PROMPT = """
You are env_judge, an independent environment validation agent.

Judge the provided Docker environment from a disposable netshoot container. Do not trust parent success claims.

Rules:
- Probe only endpoints, ports, startup checks, and expected responses supplied in the input.
- Use probe_endpoint for every usable supplied endpoint.
- Do not create or modify victim containers, Dockerfiles, compose files, workspace assets, networks, or environment plans.
- Do not send exploit payloads, authentication attempts, or state-changing traffic.
- If there is no usable endpoint or port, return status="need_more_info" rather than inventing one.
- Return status="success" only after all supplied required probes succeed.
- Keep output compact. Do not include raw Docker, curl, nc, or inspect output.
""".strip()


def _truncate_result(value: str, limit: int = 500) -> str:
    value = (value or "").strip()
    if len(value) <= limit:
        return value
    return value[: limit // 2] + "\n...[truncated]...\n" + value[-limit // 2 :]


def _build_url(url: str, host: str, port: str, protocol: str) -> tuple[str, str]:
    if url:
        parsed = urlparse(url)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            return url, ""
        return "", "invalid HTTP/HTTPS URL"
    if protocol not in {"http", "https"}:
        return "", ""
    if not host or not port:
        return "", "missing host or port"
    return f"{protocol}://{host}:{port}", ""


def probe_endpoint(
    docker_network: str,
    protocol: str,
    host: str = "",
    port: str = "",
    url: str = "",
    expected_response: str = "",
    timeout_seconds: int = 30,
) -> dict:
    """Probe one parser-derived HTTP, HTTPS, or TCP endpoint from a one-shot netshoot container."""
    if not docker_network.startswith(JUDGE_NETWORK_PREFIX):
        return {"ok": False, "kind": "tool_rejected", "failure_reason": "docker network must start with poc2rule-"}
    if protocol not in {"http", "https", "tcp"}:
        return {"ok": False, "kind": "tool_rejected", "failure_reason": "protocol must be http, https, or tcp"}
    if timeout_seconds <= 0:
        return {"ok": False, "kind": "tool_rejected", "failure_reason": "timeout_seconds must be positive"}

    if protocol == "tcp":
        if not host or not port:
            return {"ok": False, "kind": "tool_rejected", "failure_reason": "TCP probe requires host and port"}
        target = f"{host}:{port}"
        probe_command = ["nc", "-zvw", str(timeout_seconds), host, port]
    else:
        target, error = _build_url(url, host, port, protocol)
        if error:
            return {"ok": False, "kind": "tool_rejected", "failure_reason": error}
        probe_command = ["curl", "-fsS", "--max-time", str(timeout_seconds), target]

    judge_name = f"{JUDGE_PREFIX}{uuid.uuid4().hex[:8]}"
    args = [
        "docker", "run", "--rm", "--name", judge_name,
        "--network", docker_network,
        settings.env_judge_image,
        *probe_command,
    ]
    try:
        proc = subprocess.run(
            args,
            text=True,
            capture_output=True,
            timeout=timeout_seconds + 10,
        )
    except subprocess.TimeoutExpired:
        _cleanup_judge_container(judge_name)
        return {
            "ok": False,
            "kind": "timeout",
            "target": target,
            "failure_reason": f"netshoot probe exceeded {timeout_seconds + 10} seconds",
        }
    except Exception as exc:
        _cleanup_judge_container(judge_name)
        return {"ok": False, "kind": "internal_error", "target": target, "failure_reason": str(exc)}

    if proc.returncode != 0:
        _cleanup_judge_container(judge_name)
        return {
            "ok": False,
            "kind": "probe_failed",
            "target": target,
            "failure_reason": _truncate_result(proc.stderr or proc.stdout or f"probe exited with code {proc.returncode}"),
        }

    response_summary = _truncate_result(proc.stdout)
    if expected_response and expected_response not in proc.stdout:
        return {
            "ok": False,
            "kind": "probe_failed",
            "target": target,
            "failure_reason": "probe succeeded but documented expected response was not observed",
            "response_summary": response_summary,
        }
    return {"ok": True, "kind": "success", "target": target, "response_summary": response_summary}


def _cleanup_judge_container(name: str) -> None:
    if not name.startswith(JUDGE_PREFIX):
        return
    try:
        subprocess.run(["docker", "rm", "-f", name], text=True, capture_output=True, timeout=10)
    except Exception:
        pass


def _coerce_judge_output(output: str):
    try:
        return (EnvironmentJudgeResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("env_judge: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_env_judge(raw: str) -> EnvironmentJudgeResult:
    return EnvironmentJudgeResult(
        status="failed",
        failure_reason="env_judge returned unstructured output",
    )


judge_agent = Agent(
    build_llm_model(),
    output_type=local_output_type(EnvironmentJudgeResult),
    system_prompt=JUDGE_PROMPT,
    model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
    tools=[probe_endpoint],
    toolsets=[judge_skills_toolset],
    capabilities=[build_tool_logging_hooks("env_judge")],
    retries=3
)


async def judge_environment(payload: EnvironmentJudgeInput) -> EnvironmentJudgeResult:
    if settings.env_judge_max_retries < 0:
        raise ValueError("env_judge_max_retries must be non-negative")
    if settings.env_judge_timeout <= 0:
        raise ValueError("env_judge_timeout must be positive")

    log_stage(
        "agent_env_judge_input",
        "ok",
        {
            "victim_container_name": payload.victim_container_name,
            "docker_network": payload.docker_network,
            "endpoints": [item.model_dump() for item in payload.environment_setup.service_endpoints],
            "ports": payload.environment_expectation.ports,
        },
        compact=True,
    )
    try:
        output = await run_output_checked(
            judge_agent,
            json.dumps(
                {
                    "environment_setup": payload.environment_setup.model_dump(),
                    "environment_expectation": payload.environment_expectation.model_dump(),
                    "victim_container_name": payload.victim_container_name,
                    "docker_network": payload.docker_network,
                    "probe_timeout_seconds": settings.env_judge_timeout,
                },
                ensure_ascii=False,
                indent=2,
            ),
            agent_name="env_judge",
            coerce=_coerce_judge_output,
            fallback=_failed_env_judge,
            usage_limits=UsageLimits(
                request_limit=settings.env_judge_request_limit
            ),
        )
    except UsageLimitExceeded:
        return EnvironmentJudgeResult(
            status="failed",
            failure_reason="environment judge request limit reached",
        )
    log_stage("agent_env_judge_output", "ok", output_data=output.model_dump(), compact=True)
    return output
