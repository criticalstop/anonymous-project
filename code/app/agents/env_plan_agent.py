from __future__ import annotations

import json
import logging
import re
import subprocess
import traceback
from pathlib import Path
from typing import Optional

from pydantic import ValidationError
from pydantic_ai import Agent, RunContext, UsageLimits
from pydantic_ai.models import ModelSettings
from pydantic_ai_skills import SkillsToolset
from app.agents.env_build_executor import execute_task
from app.agents.env_judge import judge_environment as run_environment_judge
from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.config import settings
from app.llm import build_llm_model
from app.exceptions import EnvironmentValidationFailed
from app.logging_utils import log_stage, build_tool_logging_hooks
from app.models import (
    EnvExecutorTask,
    EnvExecutorTaskResult,
    EnvExecutorTaskStatus,
    EnvironmentJudgeInput,
    EnvironmentJudgeResult,
    EnvPlanDeps,
    EnvPlanInput,
    EnvironmentBuilderResult,
)
from app.paths import SKILLS_ROOT
from app.runtime_context import get_runtime_context

logger = logging.getLogger("poc2rule")

skills_toolset = SkillsToolset(directories=[str(SKILLS_ROOT / "env-build-plan")])

PROMPT = """
You are the parent environment-building controller.

You create Docker assets and call the child executor one task at a time.

Rules:
- Use the parsed document environment facts as source of truth.
- File-tree and key-file analysis has already been performed by vuln_doc_parser; do not repeat raw directory discovery unless it is in the staged workspace.
- `input_files` are staged workspace paths. Never reference original user paths or any path outside the workspace.
- You may read `inputs/vulnerability_document.md` and `inputs/poc*`, but must never edit them. Write generated Dockerfile, compose, entrypoint, configuration, and helper assets outside `inputs/` only.
- Write Dockerfile, docker-compose.yml, entrypoint scripts, and helper configs under the provided workspace only.
- Use `extract_tar_archive` or `extract_zip_archive` only for an archive file directly inside the workspace when its extracted layout is needed to create Docker assets. These tools never accept arbitrary paths.
- Keep target application installation and startup inside Docker even if workspace archive extraction is used.
- The final runtime must be Docker based.
- Use only a confirmed local full base image: `node:20` for Node, `python:3.12` for Python, `ruby:3.3` for Ruby, or `debian:bookworm` for generic binaries/archives. Never use `alpine`, `*-alpine`, or `*-slim` images.
- Use `/app` as container workdir.
- Do not publish job-network service ports to the host by default. Attacker, IDS, and judge containers must use Docker service DNS and container ports; Dockerfile `EXPOSE` is allowed because it does not publish a host port.
- A host mapping is permitted only when it exactly matches a caller-approved loopback binding supplied in `approved_host_port_bindings`, with a stated local-access reason. Do not use a host mapping for PoC execution, health checks, attacker/IDS connectivity, or judging.
- Call the executor with one concrete EnvExecutorTask at a time, describing the goal and constraints rather than micromanaging every diagnostic detail.
- The executor is a child agent. It will handle Docker command execution, log inspection, inspect parsing, container file reads/writes, retries, and result summarization.
- After a build/start sequence, call `judge_environment` for independent validation from a disposable netshoot container. Executor state checks are operational evidence only; do not report environment success unless the judge returns success.
- On a failed judge result, make only a concrete repair supported by the compact verdict, then re-run the independent judge within the configured retry budget.
- The judge may raise EnvironmentValidationFailed after its retry budget is exhausted; do not suppress it.
- Return EnvironmentBuilderResult.
""".strip()


def _validate_request_limit() -> int:
    request_limit = settings.env_workflow_request_limit
    if request_limit < 1:
        raise ValueError("ENV_WORKFLOW_REQUEST_LIMIT must be positive")
    return request_limit


def _safe_env_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip())
    return cleaned[:80] or "default"


def _workspace(env_id: str) -> Path:
    return get_runtime_context().vuln_workspace_root / _safe_env_id(env_id)


def _resolve_workspace_path(workspace: Path, relative_path: str) -> tuple[Path | None, str]:
    try:
        target = (workspace / relative_path).resolve()
        root = workspace.resolve()
        if root != target and root not in target.parents:
            return None, f"workspace path escape is not allowed. Current workspace:{root}"
        return target, ""
    except Exception as exc:
        return None, str(exc)


def _is_immutable_evidence(workspace: Path, target: Path) -> bool:
    inputs_dir = (workspace / "inputs").resolve()
    document_path = (inputs_dir / "vulnerability_document.md").resolve()
    if target == document_path:
        return True
    return target.parent == inputs_dir and target.name.startswith("poc")


def _validate_staged_input_files(workspace: Path, input_files: list[str]) -> list[str]:
    normalized = []
    for value in input_files:
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            candidate = workspace / candidate
        target, error = _resolve_workspace_path(workspace, str(candidate))
        if error or target is None:
            raise ValueError(f"input file must be inside workspace: {value}")
        if not target.exists():
            raise ValueError(f"staged input file does not exist: {target}")
        normalized.append(str(target))
    return normalized


def _resolve_archive_filename(workspace: Path, filename: str, suffixes: tuple[str, ...]) -> tuple[Path | None, str]:
    if not filename.lower().endswith(suffixes):
        return None, f"unsupported archive type; expected one of: {', '.join(suffixes)}"
    target, error = _resolve_workspace_path(workspace, filename)
    if error or target is None:
        return None, error
    if not target.exists():
        return None, "archive file does not exist"
    if not target.is_file():
        return None, "archive path is not a file"
    return target, ""


def _archive_destination(workspace: Path, archive: Path) -> Path:
    name = archive.name
    for suffix in (".tar.gz", ".tgz", ".zip"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    return workspace / f"{name}.extracted"
def _coerce_builder_output(output: str):
    try:
        return (EnvironmentBuilderResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("env_plan_agent: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_env_plan(deps: EnvPlanDeps, raw: str) -> EnvironmentBuilderResult:
    return EnvironmentBuilderResult(
        success=False,
        workspace_path=deps.workspace_path,
        interaction_count=deps.interaction_count,
        executor_history=deps.executor_history,
        final_status=EnvExecutorTaskStatus.failed,
        failure_reason=raw[:500] if raw else "agent returned unstructured output",
    )


def _build_agent() -> Agent:
    parent = Agent(
        build_llm_model(),
        deps_type=EnvPlanDeps,
        output_type=local_output_type(EnvironmentBuilderResult),
        system_prompt=PROMPT,
        model_settings=ModelSettings(temperature=0.1, timeout=settings.llm_timeout),
        toolsets=[skills_toolset],
        capabilities=[build_tool_logging_hooks("env_plan_agent")],
        retries=3
    )

    @parent.tool
    def write_workspace_file(ctx: RunContext[EnvPlanDeps], relative_path: str, content: str) -> dict:
        """Write a file under docker/vul_environment/<env-id>/ only."""
        workspace = Path(ctx.deps.workspace_path)
        target, error = _resolve_workspace_path(workspace, relative_path)
        if error or target is None:
            return {"ok": False, "error": error, "path": relative_path}
        if _is_immutable_evidence(workspace, target):
            return {"ok": False, "error": "vulnerability document and PoC evidence are read-only", "path": str(target)}
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            target.write_text(content, encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "error": str(exc), "path": str(target)}
        return {"ok": True, "path": str(target), "bytes": len(content.encode("utf-8"))}

    @parent.tool
    def read_workspace_file(ctx: RunContext[EnvPlanDeps], relative_path: str, max_chars: int=5000) -> dict:
        """Read a file under docker/vul_environment/<env-id>/ only."""
        workspace = Path(ctx.deps.workspace_path)
        target, error = _resolve_workspace_path(workspace, relative_path)
        if error or target is None:
            return {"ok": False, "error": error, "path": relative_path, "exists": False, "content": ""}
        if not target.exists():
            return {"ok": False, "error": "file does not exist", "path": str(target), "exists": False, "content": ""}
        if not target.is_file():
            return {"ok": False, "error": "path is not a file", "path": str(target), "exists": True, "content": ""}
        try:
            content = target.read_text(encoding="utf-8", errors="ignore")[:max_chars]
        except Exception as exc:
            return {"ok": False, "error": str(exc), "path": str(target), "exists": True, "content": ""}
        return {"ok": True, "path": str(target), "exists": True, "content": content}

    @parent.tool
    def list_workspace(
        ctx: RunContext[EnvPlanDeps],
        relative_path: str = ".",
        max_entries: Optional[int] = 200,
        max_depth: Optional[int] = None,          # 新增参数
    ) -> dict:
        """
        Return a tree-like view of files under docker/vul_environment/<env-id>/ only.

        Args:
            relative_path: Subdirectory within the workspace to list.
            max_entries: Maximum number of entries to include in the output.
            max_depth: Maximum recursion depth relative to `relative_path`.
                    None = unlimited, 0 = only direct children, 1 = one level deeper, etc.
        """
        workspace = Path(ctx.deps.workspace_path)
        target, error = _resolve_workspace_path(workspace, relative_path)
        if error or target is None:
            return {"ok": False, "error": error, "path": relative_path, "exists": False, "tree": "", "entries": []}
        if not target.exists():
            return {"ok": False, "error": "path does not exist", "path": str(target), "exists": False, "tree": "", "entries": []}
        if not target.is_dir():
            return {"ok": True, "path": str(target), "exists": True, "tree": target.name, "entries": [target.name]}

        entries = []
        lines = [f"{target.name}/"]
        try:
            iterable = sorted(target.rglob("*"))
        except Exception as exc:
            return {"ok": False, "error": str(exc), "path": str(target), "exists": True, "tree": "", "entries": []}

        count = 0
        for item in iterable:
            relative = item.relative_to(target)
            depth = len(relative.parts) - 1

            # 深度过滤
            if max_depth is not None and depth > max_depth:
                continue

            if count >= max_entries:
                lines.append("... [truncated]")
                break

            suffix = "/" if item.is_dir() else ""
            connector = "└── "
            line = f"{'    ' * depth}{connector}{relative.name}{suffix}"
            lines.append(line)
            entries.append(str(relative) + suffix)
            count += 1

        return {
            "ok": True,
            "path": str(target),
            "exists": True,
            "tree": "\n".join(lines),
            "entries": entries,
        }
    @parent.tool
    def extract_tar_archive(ctx: RunContext[EnvPlanDeps], filename: str) -> dict:
        """Extract one .tar.gz or .tgz file directly inside the workspace into a controlled sibling directory."""
        workspace = Path(ctx.deps.workspace_path)
        archive, error = _resolve_archive_filename(workspace, filename, (".tar.gz", ".tar", ".tgz", ".tar.bz2", ".tar.xz"))
        if error or archive is None:
            return {"ok": False, "error": error, "filename": filename}
        destination = _archive_destination(workspace, archive)
        if destination.exists():
            return {"ok": False, "error": "archive destination already exists", "destination": str(destination)}
        try:
            listing = subprocess.run(["tar", "-tzf", str(archive)], text=True, capture_output=True, timeout=30)
        except Exception as exc:
            return {"ok": False, "error": str(exc), "filename": filename}
        if listing.returncode != 0:
            return {"ok": False, "error": listing.stderr.strip() or "unable to list tar archive", "filename": filename}
        members = [item for item in listing.stdout.splitlines() if item]
        if any(Path(item).is_absolute() or ".." in Path(item).parts for item in members):
            return {"ok": False, "error": "archive contains unsafe paths", "filename": filename}
        try:
            destination.mkdir(parents=True, exist_ok=False)
            extracted = subprocess.run(
                ["tar", "-xzf", str(archive), "-C", str(destination), "--no-same-owner"],
                text=True,
                capture_output=True,
                timeout=120,
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc), "filename": filename}
        if extracted.returncode != 0:
            return {"ok": False, "error": extracted.stderr.strip() or "tar extraction failed", "destination": str(destination)}
        return {"ok": True, "archive": str(archive), "destination": str(destination), "member_count": len(members)}

    @parent.tool
    def extract_zip_archive(ctx: RunContext[EnvPlanDeps], filename: str) -> dict:
        """Extract one .zip file directly inside the workspace into a controlled sibling directory."""
        workspace = Path(ctx.deps.workspace_path)
        archive, error = _resolve_archive_filename(workspace, filename, (".zip",))
        if error or archive is None:
            return {"ok": False, "error": error, "filename": filename}
        destination = _archive_destination(workspace, archive)
        if destination.exists():
            return {"ok": False, "error": "archive destination already exists", "destination": str(destination)}
        try:
            listing = subprocess.run(["unzip", "-Z1", str(archive)], text=True, capture_output=True, timeout=30)
        except Exception as exc:
            return {"ok": False, "error": str(exc), "filename": filename}
        if listing.returncode != 0:
            return {"ok": False, "error": listing.stderr.strip() or "unable to list zip archive", "filename": filename}
        members = [item for item in listing.stdout.splitlines() if item]
        if any(Path(item).is_absolute() or ".." in Path(item).parts for item in members):
            return {"ok": False, "error": "archive contains unsafe paths", "filename": filename}
        try:
            destination.mkdir(parents=True, exist_ok=False)
            extracted = subprocess.run(
                ["unzip", "-q", str(archive), "-d", str(destination)],
                text=True,
                capture_output=True,
                timeout=120,
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc), "filename": filename}
        if extracted.returncode != 0:
            return {"ok": False, "error": extracted.stderr.strip() or "zip extraction failed", "destination": str(destination)}
        return {"ok": True, "archive": str(archive), "destination": str(destination), "member_count": len(members)}


    @parent.tool
    async def call_executor(ctx: RunContext[EnvPlanDeps], task: EnvExecutorTask) -> EnvExecutorTaskResult:
        """Delegate one Docker/container goal to the env_build_executor child agent and return its compact result."""
        if ctx.deps.interaction_limit is not None and ctx.deps.interaction_count >= ctx.deps.interaction_limit:
            result = EnvExecutorTaskResult(
                task_id=task.task_id,
                status=EnvExecutorTaskStatus.failed,
                failure_reason="global parent-child interaction limit reached",
            )
            ctx.deps.executor_history.append(result)
            return result
        task.workspace_path = ctx.deps.workspace_path
        ctx.deps.interaction_count += 1
        result = await execute_task(
            task,
            approved_host_port_bindings=ctx.deps.approved_host_port_bindings,
        )
        ctx.deps.executor_history.append(result)
        if result.container_name:
            ctx.deps.victim_container_name = result.container_name
        elif task.container_name:
            ctx.deps.victim_container_name = task.container_name
        if task.compose_project:
            ctx.deps.docker_network = get_runtime_context().network_name
        return result

    @parent.tool
    def set_judge_target(
        ctx: RunContext[EnvPlanDeps],
        victim_container_name: str,
        docker_network: str,
    ) -> dict:
        """Record the managed victim container and shared network for independent environment judging."""
        if not victim_container_name.startswith("poc2rule-"):
            return {"ok": False, "error": "victim container name must start with poc2rule-"}
        if not docker_network.startswith("poc2rule-"):
            return {"ok": False, "error": "docker network name must start with poc2rule-"}
        ctx.deps.victim_container_name = victim_container_name
        ctx.deps.docker_network = docker_network
        return {"ok": True, "victim_container_name": victim_container_name, "docker_network": docker_network}

    @parent.tool
    async def judge_environment(ctx: RunContext[EnvPlanDeps]) -> EnvironmentJudgeResult:
        """Independently validate the managed victim environment from a disposable netshoot container."""
        payload = EnvironmentJudgeInput(
            environment_setup=ctx.deps.environment_setup,
            environment_expectation=ctx.deps.environment_expectation,
            victim_container_name=ctx.deps.victim_container_name,
            docker_network=(
                ctx.deps.docker_network or get_runtime_context().network_name
            ),
            workspace_path=ctx.deps.workspace_path,
        )
        result = await run_environment_judge(payload)
        ctx.deps.judge_attempt_count += 1
        ctx.deps.judge_history.append(result)
        if result.status == "success":
            return result
        if result.status == "need_more_info":
            return result
        if ctx.deps.judge_attempt_count > settings.env_judge_max_retries:
            raise EnvironmentValidationFailed(
                "independent environment validation failed after configured retry budget",
                ctx.deps.judge_history,
            )
        return result

    return parent


async def plan_environment(payload: EnvPlanInput) -> EnvironmentBuilderResult:
    request_limit = _validate_request_limit()
    workspace = _workspace(payload.env_id)
    workspace.mkdir(parents=True, exist_ok=True)
    if payload.global_interaction_limit is not None and payload.global_interaction_limit < 1:
        raise ValueError("global_interaction_limit must be positive when provided")
    staged_input_files = _validate_staged_input_files(workspace, payload.input_files)
    deps = EnvPlanDeps(
        workspace_path=str(workspace),
        environment_setup=payload.environment_setup,
        environment_expectation=payload.environment_expectation,
        interaction_limit=payload.global_interaction_limit,
        docker_network=get_runtime_context().network_name,
        host_port_publish_reason=payload.host_port_publish_reason,
        approved_host_port_bindings=payload.approved_host_port_bindings,
    )
    log_stage(
        "agent_env_plan_input",
        "ok",
        {
            "environment_type": payload.environment_setup.environment_type,
            "ports": payload.environment_expectation.ports,
            "input_files": staged_input_files,
            "workspace_path": str(workspace),
            "interaction_limit": deps.interaction_limit,
            "approved_host_port_bindings": [
                binding.model_dump() for binding in deps.approved_host_port_bindings
            ],
            "request_limit": request_limit,
        },
    )
    agent = _build_agent()
    output = await run_output_checked(
        agent,
        json.dumps(
            {
                "workspace_path": str(workspace),
                "interaction_limit": deps.interaction_limit,
                "input_files": staged_input_files,
                "approved_host_port_bindings": [
                    binding.model_dump() for binding in deps.approved_host_port_bindings
                ],
                "host_port_publish_reason": deps.host_port_publish_reason,
                "environment_setup": payload.environment_setup.model_dump(),
                "environment_expectation": payload.environment_expectation.model_dump(),
            },
            ensure_ascii=False,
            indent=2,
        ),
        agent_name="env_plan_agent",
        coerce=_coerce_builder_output,
        fallback=lambda raw: _failed_env_plan(deps, raw),
        deps=deps,
        usage_limits=UsageLimits(request_limit=request_limit),
    )
    output.workspace_path = output.workspace_path or str(workspace)
    output.interaction_count = deps.interaction_count
    output.executor_history = deps.executor_history
    output.judge_history = deps.judge_history
    output.judge_result = deps.judge_history[-1] if deps.judge_history else None
    if output.success and (output.judge_result is None or output.judge_result.status != "success"):
        output.success = False
        output.failure_reason = "environment success requires an independent judge verdict"
    if (
        deps.interaction_limit is not None
        and deps.interaction_count >= deps.interaction_limit
        and not output.success
    ):
        output.failure_reason = output.failure_reason or "configured global executor interaction limit reached"
    log_stage("agent_env_plan_output", "ok", output_data=output.model_dump())
    return output
