from __future__ import annotations

import json
import logging
import re
import subprocess
import traceback
from pathlib import Path
from typing import Callable

import yaml
from pydantic import ValidationError
from pydantic_ai import Agent, RunContext, UsageLimits
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.models import ModelSettings
from pydantic_ai_skills import SkillsToolset

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import build_tool_logging_hooks, log_stage
from app.models import (
    DockerCommandResult,
    DockerCommandStatus,
    EnvExecutorDeps,
    EnvExecutorTask,
    EnvExecutorTaskResult,
    EnvExecutorTaskStatus,
    HostPortBinding,
)
from app.paths import SKILLS_ROOT
from app.runtime_context import get_runtime_context

logger = logging.getLogger("poc2rule")


CONTAINER_PREFIX = "poc2rule-"
executor_skills_toolset = SkillsToolset(directories=[str(SKILLS_ROOT / "env-build-execute")])


def _under_vul_environment(path: str) -> bool:
    try:
        target = Path(path).expanduser()
        if not target.is_absolute():
            target = Path.cwd() / target
        resolved = target.resolve()
        root = get_runtime_context().vuln_workspace_root.resolve()
        return resolved == root or root in resolved.parents
    except Exception:
        return False


def _resolve_task_workspace_path(workspace_path: str, path: str) -> tuple[Path | None, str]:
    try:
        workspace = Path(workspace_path).resolve()
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            candidate = workspace / candidate
        target = candidate.resolve()
        if not _under_vul_environment(str(target)):
            return None, (
                "path must be under the job vul_environment workspace: "
                f"{get_runtime_context().vuln_workspace_root}"
            )
        if target != workspace and workspace not in target.parents:
            return None, "path must be under the task workspace"
        return target, ""
    except Exception as exc:
        return None, str(exc)


def _compact(text: str, limit: int = 500) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit // 2] + "\n...[truncated]...\n" + text[-limit // 2 :]


def _command_summary(args: list[str]) -> str:
    return " ".join(args[:8])


def _tool_rejected(reason: str, args: list[str] | None = None) -> DockerCommandResult:
    return DockerCommandResult(
        status=DockerCommandStatus.tool_rejected,
        reason=reason,
        command_summary=_command_summary(args or []),
        stderr=reason,
    )


def _internal_error(reason: str, args: list[str] | None = None) -> DockerCommandResult:
    return DockerCommandResult(
        status=DockerCommandStatus.internal_error,
        reason=reason,
        command_summary=_command_summary(args or []),
        stderr=reason,
    )


def _managed_container_error(name: str) -> DockerCommandResult | None:
    if not name or not name.startswith(CONTAINER_PREFIX):
        return _tool_rejected(
            f"container name must start with {CONTAINER_PREFIX}: {name or '<empty>'}"
        )
    return None


def _volume_mount_allowed(volume: str) -> bool:
    host_path = volume.split(":", 1)[0]
    return _under_vul_environment(host_path)


def _run_command(args: list[str], timeout_seconds: int) -> DockerCommandResult:
    try:
        proc = subprocess.run(
            args,
            text=True,
            capture_output=True,
            timeout=max(1, timeout_seconds),
        )
        status = (
            DockerCommandStatus.success
            if proc.returncode == 0
            else DockerCommandStatus.docker_failed
        )
        reason = "" if proc.returncode == 0 else f"docker exited with code {proc.returncode}"
        return DockerCommandResult(
            status=status,
            reason=reason,
            command_summary=_command_summary(args),
            stdout=proc.stdout[-10000:],
            stderr=proc.stderr[-10000:],
            returncode=proc.returncode,
        )
    except subprocess.TimeoutExpired as exc:
        return DockerCommandResult(
            status=DockerCommandStatus.timeout,
            reason=f"docker command exceeded timeout of {max(1, timeout_seconds)} seconds",
            command_summary=_command_summary(args),
            stdout=(exc.stdout or "")[-10000:] if isinstance(exc.stdout, str) else "",
            stderr=(exc.stderr or "")[-10000:] if isinstance(exc.stderr, str) else "",
            timed_out=True,
        )
    except Exception as exc:
        return _internal_error(str(exc), args)


def _validate_docker_build(args: list[str]) -> str:
    context_path = args[-1] if args else ""
    if not context_path or context_path.startswith("-") or not _under_vul_environment(context_path):
        return "docker build context must be under the job vul_environment workspace"
    for index, value in enumerate(args[:-1]):
        if value in {"-f", "--file"}:
            if index + 1 >= len(args) or not _under_vul_environment(args[index + 1]):
                return "docker build Dockerfile path must be under the job vul_environment workspace"
    return ""


def _validate_docker_network(args: list[str]) -> str:
    if not args or args[0] not in {"create", "inspect", "rm"}:
        return "docker_network only permits create, inspect, or rm"
    if len(args) < 2 or not args[-1].startswith(CONTAINER_PREFIX):
        return f"managed network name must start with {CONTAINER_PREFIX}"
    return ""


def _validate_docker_command(args: list[str]) -> str:
    if len(args) < 2:
        return "docker subcommand is required"
    subcommand = args[1]
    dedicated_tools = {
        "build": "docker_build",
        "network": "docker_network",
        "run": "docker_run",
        "compose": "docker_compose_up, docker_compose_ps, or docker_compose_logs",
        "logs": "docker_logs",
        "inspect": "docker_inspect",
        "exec": "container_read or container_write",
        "cp": "container_read or container_write",
        "rm": "docker_remove_container",
    }
    if subcommand in dedicated_tools:
        return f"docker {subcommand} is blocked here; use {dedicated_tools[subcommand]} instead"
    if subcommand in {"ps", "version"}:
        return ""
    return "docker_command only permits docker ps and docker version"


def _port_number(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text.isdigit():
        return None
    port = int(text)
    return port if 1 <= port <= 65535 else None


def _approved_binding_set(bindings: list[HostPortBinding]) -> set[tuple[str, int, int, str]]:
    return {
        (binding.host_ip, binding.host_port, binding.container_port, binding.protocol)
        for binding in bindings
    }


def _short_port_binding(value: object) -> tuple[str, int, int, str] | None:
    text = str(value).strip()
    if not text:
        return None
    protocol = "tcp"
    if "/" in text:
        text, protocol = text.rsplit("/", 1)
        if protocol not in {"tcp", "udp"}:
            return None
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\]:(\d+):(\d+)", text)
        if not match:
            return None
        host_ip, host_port, container_port = match.groups()
    else:
        parts = text.split(":")
        if len(parts) == 1:
            return None if _port_number(parts[0]) is None else ("", 0, 0, protocol)
        if len(parts) != 3:
            return None
        host_ip, host_port, container_port = parts
    parsed_host_port = _port_number(host_port)
    parsed_container_port = _port_number(container_port)
    if parsed_host_port is None or parsed_container_port is None:
        return None
    return host_ip, parsed_host_port, parsed_container_port, protocol


def _long_port_binding(value: object) -> tuple[str, int, int, str] | None:
    if not isinstance(value, dict) or value.get("mode") == "host":
        return None
    if "published" not in value or value.get("published") in {None, ""}:
        return ("", 0, 0, str(value.get("protocol", "tcp")))
    host_ip = str(value.get("host_ip", "")).strip()
    host_port = _port_number(value.get("published"))
    container_port = _port_number(value.get("target"))
    protocol = str(value.get("protocol", "tcp")).strip()
    if host_port is None or container_port is None or protocol not in {"tcp", "udp"}:
        return None
    return host_ip, host_port, container_port, protocol


def _validate_compose_ports(content: str, allowed_bindings: list[HostPortBinding]) -> str:
    try:
        compose = yaml.safe_load(content) or {}
    except yaml.YAMLError as exc:
        return f"invalid compose YAML: {exc}"
    if not isinstance(compose, dict) or not isinstance(compose.get("services", {}), dict):
        return "compose services must be a mapping"
    approved = _approved_binding_set(allowed_bindings)
    for service_name, service in compose["services"].items():
        if not isinstance(service, dict):
            return f"compose service must be a mapping: {service_name}"
        ports = service.get("ports", [])
        if ports is None:
            continue
        if not isinstance(ports, list):
            return f"compose ports must be a list: {service_name}"
        for port in ports:
            binding = _long_port_binding(port) if isinstance(port, dict) else _short_port_binding(port)
            if binding is None:
                return f"unsupported or unsafe host port mapping in service {service_name}: {port!r}"
            host_ip, host_port, container_port, _ = binding
            if not host_ip:
                if host_port == 0 and container_port == 0:
                    continue
                return f"host port mapping must explicitly bind loopback in service {service_name}: {port!r}"
            if host_ip not in {"127.0.0.1", "::1"}:
                return f"host port mapping must bind 127.0.0.1 or ::1 in service {service_name}: {port!r}"
            if binding not in approved:
                return f"host port mapping is not caller-approved in service {service_name}: {port!r}"
    return ""


def _execute_with_task_retries(
    ctx: RunContext[EnvExecutorDeps],
    requested_timeout: int,
    operation: Callable[[int], DockerCommandResult],
) -> DockerCommandResult:
    timeout = min(max(1, requested_timeout), ctx.deps.task.timeout_seconds)
    result = operation(timeout)
    while (
        result.status == DockerCommandStatus.timeout
        and ctx.deps.retry_count < ctx.deps.task.max_retries
    ):
        ctx.deps.retry_count += 1
        result = operation(timeout)
    return result


def _task_path(ctx: RunContext[EnvExecutorDeps], path: str) -> tuple[Path | None, DockerCommandResult | None]:
    target, error = _resolve_task_workspace_path(ctx.deps.workspace_path, path)
    if error or target is None:
        return None, _tool_rejected(error or "invalid task workspace path")
    return target, None


EXECUTOR_PROMPT = """
You are env_build_executor, a child execution agent delegated by env_plan_agent.

You receive one task and dependency-scoped authorizations. The task workspace, generated image, approved host-port bindings, timeout, and retry budget are authoritative. Do not infer or widen them.

Tool policy:
- Use docker_build for the task-authorized generated image and docker_network for managed network create, inspect, or removal.
- Compose is limited to docker_compose_up (`up -d` or `up -d --build`), docker_compose_ps, and docker_compose_logs.
- docker_command only permits docker ps and docker version.
- Use docker_run for a detached managed container; use docker_remove_container, docker_logs, docker_inspect, container_read, and container_write only for their dedicated operations.
- Use only the image supplied by the parent through task.image_name. Do not substitute or invent image names. Do not pull images from registries.
- Docker tool results distinguish tool_rejected, docker_failed, timeout, and internal_error. Do not retry a tool_rejected result unchanged.
- Command timeouts and actual transient retries are bounded by the delegated task. Do not invent a fixed retry count.
- Do not execute target commands on the host, return raw logs to the parent, or redesign the overall environment.

Return exactly one EnvExecutorTaskResult.
""".strip()


def build_executor_agent() -> Agent:
    child = Agent(
        build_llm_model(),
        deps_type=EnvExecutorDeps,
        output_type=local_output_type(EnvExecutorTaskResult),
        system_prompt=EXECUTOR_PROMPT,
        model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
        toolsets=[executor_skills_toolset],
        capabilities=[build_tool_logging_hooks("env_build_executor")],
        retries=3
    )

    @child.tool
    def docker_command(
        ctx: RunContext[EnvExecutorDeps],
        args: list[str],
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Run only docker ps or docker version."""
        command_args = ["docker", *args]
        error = _validate_docker_command(command_args)
        if error:
            return _tool_rejected(error, command_args)
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(command_args, timeout)
        )

    @child.tool
    def docker_build(
        ctx: RunContext[EnvExecutorDeps],
        context_path: str = ".",
        dockerfile_path: str = "",
        timeout_seconds: int = 180,
    ) -> DockerCommandResult:
        """Build the task-authorized image from the task workspace."""
        if not ctx.deps.authorized_image:
            return _tool_rejected("task.image_name is required for docker_build")
        context, rejection = _task_path(ctx, context_path)
        if rejection:
            return rejection
        dockerfile: Path | None = None
        if dockerfile_path:
            dockerfile, rejection = _task_path(ctx, dockerfile_path)
            if rejection:
                return rejection
        args = ["docker", "build", "-t", ctx.deps.authorized_image]
        if dockerfile:
            args.extend(["-f", str(dockerfile)])
        args.append(str(context))
        error = _validate_docker_build(args[2:])
        if error:
            return _tool_rejected(error, args)
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )

    @child.tool
    def docker_network(
        ctx: RunContext[EnvExecutorDeps],
        action: str,
        name: str,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Create, inspect, or remove one managed poc2rule- Docker network."""
        args = ["docker", "network", action, name]
        error = _validate_docker_network([action, name])
        if error:
            return _tool_rejected(error, args)
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )
    
    def compose_target(
        ctx: RunContext[EnvExecutorDeps],
        compose_file: str,
        project_name: str,
        command_args: list[str],
    ) -> tuple[Path | None, str, DockerCommandResult | None]:
        compose_path, rejection = _task_path(ctx, compose_file)
        if rejection:
            return None, "", rejection
        if not project_name or not project_name.startswith(CONTAINER_PREFIX):
            return None, "", _tool_rejected(
                f"compose project name must start with {CONTAINER_PREFIX}", command_args
            )
        if not compose_path.is_file():
            return None, "", _tool_rejected("compose_file must be a file", command_args)
        try:
            return compose_path, compose_path.read_text(encoding="utf-8", errors="ignore"), None
        except Exception as exc:
            return None, "", _internal_error(str(exc), command_args)

    @child.tool
    def docker_compose_up(
        ctx: RunContext[EnvExecutorDeps],
        compose_file: str,
        project_name: str,
        build: bool = False,
        timeout_seconds: int = 180,
    ) -> DockerCommandResult:
        """Start compose only as up -d or up -d --build."""
        command_args = ["docker", "compose", "-f", compose_file, "-p", project_name, "up", "-d"]
        if build:
            command_args.append("--build")
        compose_path, content, rejection = compose_target(ctx, compose_file, project_name, command_args)
        if rejection:
            return rejection
        command_args[3] = str(compose_path)
        for match in re.finditer(r"^\s*container_name\s*:\s*['\"]?([^\s'\"]+)", content, flags=re.MULTILINE):
            if not match.group(1).startswith(CONTAINER_PREFIX):
                return _tool_rejected(
                    f"compose container_name must start with {CONTAINER_PREFIX}: {match.group(1)}",
                    command_args,
                )
        port_error = _validate_compose_ports(content, ctx.deps.approved_host_port_bindings)
        if port_error:
            return _tool_rejected(port_error, command_args)
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(command_args, timeout)
        )

    @child.tool
    def docker_compose_ps(
        ctx: RunContext[EnvExecutorDeps],
        compose_file: str,
        project_name: str,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Show status for one managed compose project."""
        command_args = ["docker", "compose", "-f", compose_file, "-p", project_name, "ps"]
        compose_path, _, rejection = compose_target(ctx, compose_file, project_name, command_args)
        if rejection:
            return rejection
        command_args[3] = str(compose_path)
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(command_args, timeout)
        )

    @child.tool
    def docker_compose_logs(
        ctx: RunContext[EnvExecutorDeps],
        compose_file: str,
        project_name: str,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Read logs for one managed compose project."""
        command_args = ["docker", "compose", "-f", compose_file, "-p", project_name, "logs"]
        compose_path, _, rejection = compose_target(ctx, compose_file, project_name, command_args)
        if rejection:
            return rejection
        command_args[3] = str(compose_path)
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(command_args, timeout)
        )

    @child.tool
    def docker_run(
        ctx: RunContext[EnvExecutorDeps],
        image: str,
        name: str,
        remove_after_use: bool = False,
        network: str = "",
        volumes: list[str] | None = None,
        command: list[str] | None = None,
        timeout_seconds: int = 180,
    ) -> DockerCommandResult:
        """Start one detached managed container with a task-authorized image."""
        invalid_name = _managed_container_error(name)
        if invalid_name:
            return invalid_name
        if ctx.deps.authorized_image and image != ctx.deps.authorized_image:
            return _tool_rejected(
                f"image must match task.image_name: {ctx.deps.authorized_image}"
            )
        args = ["docker", "run", "-d"]
        if remove_after_use:
            args.append("--rm")
        args.extend(["--name", name])
        if network:
            args.extend(["--network", network])
        for volume in volumes or []:
            host_path = volume.split(":", 1)[0]
            _, error = _resolve_task_workspace_path(ctx.deps.workspace_path, host_path)
            if error:
                return _tool_rejected(f"volume host path must be under task workspace: {volume}")
            args.extend(["-v", volume])
        args.append(image)
        args.extend(command or [])
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )

    @child.tool
    def docker_remove_container(
        ctx: RunContext[EnvExecutorDeps],
        container: str,
        force: bool = True,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Remove only one managed poc2rule- container."""
        invalid_name = _managed_container_error(container)
        if invalid_name:
            return invalid_name
        args = ["docker", "rm", *( ["-f"] if force else [] ), container]
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )

    @child.tool
    def docker_logs(
        ctx: RunContext[EnvExecutorDeps],
        container: str,
        tail: int = 100,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Read up to the last 100 lines from one managed container."""
        invalid_name = _managed_container_error(container)
        if invalid_name:
            return invalid_name
        args = ["docker", "logs", "--tail", str(min(max(tail, 1), 100)), container]
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )

    @child.tool
    def docker_inspect(
        ctx: RunContext[EnvExecutorDeps],
        target: str,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Inspect a managed container/network or task-authorized image."""
        allowed_targets = {ctx.deps.authorized_image}
        if target.startswith(CONTAINER_PREFIX) or target in allowed_targets:
            args = ["docker", "inspect", target]
            return _execute_with_task_retries(
                ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
            )
        return _tool_rejected("inspect target must be managed or task-authorized")

    @child.tool
    def container_read(
        ctx: RunContext[EnvExecutorDeps],
        container: str,
        path: str,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Read one file inside a managed poc2rule- container."""
        invalid_name = _managed_container_error(container)
        if invalid_name:
            return invalid_name
        args = ["docker", "exec", container, "sh", "-lc", f"'cat {path}'"]
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )

    @child.tool
    def container_write(
        ctx: RunContext[EnvExecutorDeps],
        container: str,
        path: str,
        content: str,
        timeout_seconds: int = 30,
    ) -> DockerCommandResult:
        """Write one file inside a managed poc2rule- container."""
        invalid_name = _managed_container_error(container)
        if invalid_name:
            return invalid_name
        marker = "__POC2RULE_ENV_BUILDER_EOF__"
        shell_command = f"cat > {path} <<'{marker}'\n{content}\n{marker}\n"
        args = ["docker", "exec", container, "sh", "-lc", shell_command]
        return _execute_with_task_retries(
            ctx, timeout_seconds, lambda timeout: _run_command(args, timeout)
        )

    return child


def _coerce_result(output: str, task: EnvExecutorTask):
    try:
        return (EnvExecutorTaskResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("env_build_executor: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_env_executor(task: EnvExecutorTask, raw: str) -> EnvExecutorTaskResult:
    return EnvExecutorTaskResult(
        task_id=task.task_id,
        status=EnvExecutorTaskStatus.failed,
        summary=_compact(raw),
        container_name=task.container_name,
        failure_reason="executor returned unstructured output",
    )


async def execute_task(
    task: EnvExecutorTask,
    approved_host_port_bindings: list[HostPortBinding] | None = None,
) -> EnvExecutorTaskResult:
    """Run one dependency-scoped executor child task."""
    if task.timeout_seconds < 1:
        return EnvExecutorTaskResult(
            task_id=task.task_id,
            status=EnvExecutorTaskStatus.failed,
            failure_reason="task.timeout_seconds must be positive",
        )
    if task.max_retries < 0:
        return EnvExecutorTaskResult(
            task_id=task.task_id,
            status=EnvExecutorTaskStatus.failed,
            failure_reason="task.max_retries must be non-negative",
        )
    deps = EnvExecutorDeps(
        task=task,
        workspace_path=task.workspace_path,
        authorized_image=task.image_name,
        approved_host_port_bindings=list(approved_host_port_bindings or []),
    )
    log_stage("agent_env_executor_task_input", "ok", task.model_dump())
    executor = build_executor_agent()
    try:
        output = await run_output_checked(
            executor,
            json.dumps(
                {
                    "workspace_path": deps.workspace_path,
                    "task": task.model_dump(),
                    "result_requirements": {
                        "return_raw_logs": False,
                        "return_raw_inspect": False,
                        "summary_max_chars": 800,
                    },
                },
                ensure_ascii=False,
                indent=2,
            ),
            agent_name="env_build_executor",
            coerce=lambda raw_output: _coerce_result(raw_output, task),
            fallback=lambda raw: _failed_env_executor(task, raw),
            deps=deps,
            usage_limits=UsageLimits(request_limit=settings.env_executor_request_limit),
        )
    except UsageLimitExceeded:
        return EnvExecutorTaskResult(
            task_id=task.task_id,
            status=EnvExecutorTaskStatus.failed,
            container_name=task.container_name,
            retry_count=deps.retry_count,
            failure_reason="executor request limit reached",
        )
    output.task_id = output.task_id or task.task_id
    output.container_name = output.container_name or task.container_name
    output.retry_count = deps.retry_count
    log_stage("agent_env_executor_task_output", "ok", output_data=output.model_dump())
    return output
