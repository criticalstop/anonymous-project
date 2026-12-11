from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

from app.logging_utils import log_stage
from app.runtime_context import RuntimeContext


@dataclass
class RuntimeStartResult:
    success: bool
    stdout: str = ""
    stderr: str = ""
    failure_reason: str = ""


def _compose_env(context: RuntimeContext) -> dict[str, str]:
    context.create_directories()
    env = os.environ.copy()
    env.update(
        {
            "POC2RULE_VICTIM_IMAGE": os.getenv("POC2RULE_VICTIM_IMAGE", "poc2rule-victim"),
            "POC2RULE_ATTACKER_IMAGE": os.getenv("POC2RULE_ATTACKER_IMAGE", "poc2rule-attacker"),
            "POC2RULE_VICTIM_CONTAINER": context.victim_container,
            "POC2RULE_ATTACKER_CONTAINER": context.attacker_container,
            "POC2RULE_NETWORK_NAME": context.network_name,
            "POC2RULE_WORKSPACE_ROOT": str(context.workspace_root),
            "POC2RULE_POC_DIR": str(context.poc_dir),
        }
    )
    return env


def _compose_command(context: RuntimeContext, *args: str) -> list[str]:
    return [
        "docker",
        "compose",
        "-f",
        str(context.job_compose_file),
        "-p",
        context.project_name,
        *args,
    ]


def start_job_runtime(context: RuntimeContext) -> RuntimeStartResult:
    if context.is_legacy:
        return RuntimeStartResult(success=True)
    cmd = _compose_command(context, "up", "-d", "--remove-orphans", "victim", "attacker")
    proc = subprocess.run(
        cmd,
        cwd=str(context.job_compose_file.parent),
        env=_compose_env(context),
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        result = RuntimeStartResult(
            success=False,
            stdout=proc.stdout,
            stderr=proc.stderr,
            failure_reason=(proc.stderr or proc.stdout or "docker compose up failed")[-2000:],
        )
    else:
        result = RuntimeStartResult(success=True, stdout=proc.stdout, stderr=proc.stderr)
    log_stage(
        "job_runtime_start",
        "ok" if result.success else "error",
        {
            "job_id": context.job_id,
            "project": context.project_name,
            "network": context.network_name,
        },
        {"stdout": result.stdout[-1000:], "stderr": result.stderr[-1000:]},
        error=None if result.success else result.failure_reason,
    )
    return result


def restore_job_victim(context: RuntimeContext) -> RuntimeStartResult:
    """Restore only the scaffold victim for a job-scoped runtime."""
    if context.is_legacy:
        return RuntimeStartResult(success=True)
    subprocess.run(
        ["docker", "rm", "-f", context.victim_container],
        capture_output=True,
        text=True,
        timeout=30,
    )
    cmd = _compose_command(context, "up", "-d", "--no-deps", "victim")
    proc = subprocess.run(
        cmd,
        cwd=str(context.job_compose_file.parent),
        env=_compose_env(context),
        capture_output=True,
        text=True,
        timeout=300,
    )
    result = RuntimeStartResult(
        success=proc.returncode == 0,
        stdout=proc.stdout,
        stderr=proc.stderr,
        failure_reason="" if proc.returncode == 0 else (proc.stderr or proc.stdout or "victim restore failed")[-2000:],
    )
    log_stage(
        "job_runtime_restore_victim",
        "ok" if result.success else "error",
        {"job_id": context.job_id, "container": context.victim_container},
        {"stdout": result.stdout[-1000:], "stderr": result.stderr[-1000:]},
        error=None if result.success else result.failure_reason,
    )
    return result


def stop_job_runtime(context: RuntimeContext) -> None:
    if context.is_legacy:
        return
    commands = [
        ["docker", "rm", "-f", context.suricata_container],
        _compose_command(context, "down", "-v", "--remove-orphans"),
        ["docker", "network", "rm", context.network_name],
    ]
    for command in commands:
        try:
            subprocess.run(
                command,
                cwd=str(context.job_compose_file.parent),
                env=_compose_env(context),
                capture_output=True,
                text=True,
                timeout=120,
            )
        except Exception as exc:
            log_stage(
                "job_runtime_cleanup",
                "warning",
                {"job_id": context.job_id, "command": command},
                error=str(exc),
            )
