from __future__ import annotations
import hashlib
import time
import shutil
import subprocess
from app.config import settings
from app.logging_utils import log_stage
from app.models import CompileResult
from app.runtime_context import get_runtime_context

SURICATA_CONTAINER = "poc2rule-suricata"


def _file_sha256(path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def get_environment_fingerprint() -> dict[str, str | int]:
    runtime = get_runtime_context()
    version = ""
    image_ids: dict[str, str] = {}
    try:
        proc = subprocess.run(
            [
                "docker", "exec", runtime.suricata_container,
                "suricata", "--build-info",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            version = next(
                (line.strip() for line in proc.stdout.splitlines()
                 if line.strip().startswith("This is Suricata")),
                "",
            )
    except Exception:
        pass
    for name, container in (
        ("suricata", runtime.suricata_container),
        ("victim", runtime.victim_container),
        ("attacker", runtime.attacker_container),
    ):
        try:
            proc = subprocess.run(
                ["docker", "inspect", "-f", "{{.Image}}", container],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0:
                image_ids[name] = proc.stdout.strip()
        except Exception:
            continue
    return {
        "suricata_version": version,
        "suricata_config_sha256": _file_sha256(runtime.suricata_config_path),
        "rules_sha256": _file_sha256(runtime.rules_path),
        "suricata_image_id": image_ids.get("suricata", ""),
        "victim_image_id": image_ids.get("victim", ""),
        "attacker_image_id": image_ids.get("attacker", ""),
    }


def compile_suricata_rule(rule_text: str) -> CompileResult:
    runtime = get_runtime_context()
    runtime.rules_path.parent.mkdir(parents=True, exist_ok=True)
    runtime.rules_path.write_text(rule_text, encoding="utf-8")

    if shutil.which("docker") is None:
        result = CompileResult(success=False, stderr="docker not installed")
        log_stage("compile_suricata_rule", "error", {"rule": rule_text[:200]}, result.model_dump(), error=result.stderr)
        return result

    rules_mount = f"{runtime.rules_path.as_posix()}:/rules/generated.rules"
    command = [
        "docker", "run", "--rm",
        "-v", rules_mount,
        settings.suricata_image,
        "-T", "-S", "/rules/generated.rules",
    ]
    proc = subprocess.run(command, capture_output=True, text=True)
    result = CompileResult(success=proc.returncode == 0, stdout=proc.stdout, stderr=proc.stderr)
    log_stage("compile_suricata_rule", "ok" if result.success else "error", {"rule": rule_text[:200]}, result.model_dump(), error=None if result.success else result.stderr)
    return result

def clear_suricata_logs_in_container() -> None:
    if shutil.which("docker") is None:
        log_stage("clear_suricata_logs", "error", error="docker not installed")
        return

    container_name = get_runtime_context().suricata_container
    # Use rm -f instead of truncate: truncate leaves the inode in place and
    # Suricata's open file handle can keep writing at its old offset, leaking
    # stale alert entries into the next iteration's validation window.
    command = [
        "docker",
        "exec",
        container_name,
        "sh",
        "-lc",
        "rm -f /var/log/suricata/eve.json",
    ]
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        log_stage(
            "clear_suricata_logs",
            "error",
            {"container": container_name, "command": command},
            {"stdout": proc.stdout, "stderr": proc.stderr},
            error=proc.stderr or proc.stdout,
        )
        return

    flush_suricata_logs()

    log_stage(
        "clear_suricata_logs",
        "ok",
        {"container": container_name, "command": command},
        {"stdout": proc.stdout, "stderr": proc.stderr},
    )


def _suricata_container_exists(container_name: str = SURICATA_CONTAINER) -> bool:
    try:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Status}}", container_name],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _current_victim_id() -> str:
    """返回当前 Job 的 running victim 容器 ID,没有则空串。"""
    try:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.Id}}", get_runtime_context().victim_container],
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except Exception:
        return ""


def _suricata_netns_matches_victim(container_name: str = SURICATA_CONTAINER) -> bool:
    """判断 suricata 是否仍然共享当前 running victim 的 netns。

    当 victim 被 docker rm -f 重建后,suricata 的 NetworkMode 仍是 container:<旧id>,
    但该 id 已不再对应当前 victim。此时 docker stop/start 无法恢复连接,
    必须 rm -f 后用 --network container:poc2rule-victim 重建。
    """
    victim_id = _current_victim_id()
    if not victim_id:
        return False  # victim 不存在 -> 无法匹配
    try:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", container_name],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return False
        netmode = proc.stdout.strip()
    except Exception:
        return False
    return netmode == f"container:{victim_id}"


def _suricata_container_running(container_name: str = SURICATA_CONTAINER) -> bool:
    try:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0 and proc.stdout.strip() == "true"
    except Exception:
        return False


def _suricata_run_args() -> list[str]:
    """docker run args mirroring the old docker-compose suricata service,
    but with network_mode: service:victim replaced by --network container:<victim>."""
    runtime = get_runtime_context()
    rules_dir = runtime.rules_path.parent
    suricata_dir = runtime.suricata_config_path.parent
    logs_suricata = runtime.logs_dir / "suricata"
    logs_suricata.mkdir(parents=True, exist_ok=True)
    return [
        "docker", "run", "-d",
        "--name", runtime.suricata_container,
        "--network", f"container:{runtime.victim_container}",
        "--cap-add", "NET_ADMIN",
        "--cap-add", "NET_RAW",
        "--cap-add", "SYS_NICE",
        "-v", f"{runtime.suricata_config_path}:/etc/suricata/suricata.yaml",
        "-v", f"{rules_dir}:/rules",
        "-v", f"{logs_suricata}:/var/log/suricata",
        settings.suricata_image,
        "-k", "none",
        "-c", "/etc/suricata/suricata.yaml",
        "-i", "eth0",
        "-l", "/var/log/suricata",
    ]


def _suricatasc(command: str, container_name: str = "") -> CompileResult:
    """Run one suricatasc command inside the running Suricata container.
      - reload-rules:      re-read -S rules file into the running engine
      - reopen-log-files:  flush + reopen eve.json/fast.log/etc.
    """
    container_name = container_name or get_runtime_context().suricata_container
    proc = subprocess.run(
        ["docker", "exec", container_name, "suricatasc", "-c", command],
        capture_output=True,
        text=True,
    )
    # suricatasc prints e.g. '{"message": "done", "return": "OK"}' on success;
    # failure surfaces as a non-zero exit or a "NOK"/error message.
    combined = (proc.stdout or "") + (proc.stderr or "")
    ok = proc.returncode == 0 and "NOK" not in combined and "error" not in combined.lower()
    err = proc.stderr if (ok or proc.stderr) else combined[-500:]
    return CompileResult(success=ok, stdout=proc.stdout, stderr=err)


def reload_rules(container_name: str = "") -> CompileResult:
    """Reload the ruleset from the -S rules file into the RUNNING engine.

    Used after compile_suricata_rule so the freshly written rule takes effect
    without a container restart.
    """
    container_name = container_name or get_runtime_context().suricata_container
    if shutil.which("docker") is None:
        result = CompileResult(success=False, stderr="docker not installed")
        log_stage("reload_rules", "error", {"container_name": container_name}, result.model_dump(), error=result.stderr)
        return result
    if not _suricata_container_running(container_name):
        result = CompileResult(success=False, stderr=f"container {container_name} not running")
        log_stage("reload_rules", "error", {"container_name": container_name}, result.model_dump(), error=result.stderr)
        return result
    result = _suricatasc("reload-rules", container_name)
    log_stage("reload_rules", "ok" if result.success else "error", {"container_name": container_name}, result.model_dump(), error=None if result.success else result.stderr)
    return result


def flush_suricata_logs(container_name: str = "") -> CompileResult:
    """Flush buffered eve.json writes by reopening the log files.

    Used before any offset-based eve.json read so pending alerts are on disk.
    (Rules are NOT reloaded here — use reload_rules for that.)
    """
    container_name = container_name or get_runtime_context().suricata_container
    if shutil.which("docker") is None:
        result = CompileResult(success=False, stderr="docker not installed")
        log_stage("reload_suricata_container", "error", {"container_name": container_name}, result.model_dump(), error=result.stderr)
        return result
    if not _suricata_container_running(container_name):
        result = CompileResult(success=False, stderr=f"container {container_name} not running")
        log_stage("reload_suricata_container", "error", {"container_name": container_name}, result.model_dump(), error=result.stderr)
        return result
    result = _suricatasc("reopen-log-files", container_name)
    log_stage("reload_suricata_container", "ok" if result.success else "error", {"container_name": container_name}, result.model_dump(), error=None if result.success else result.stderr)
    return result


def restart_suricata_container(container_name: str = "") -> CompileResult:
    container_name = container_name or get_runtime_context().suricata_container
    if shutil.which("docker") is None:
        result = CompileResult(success=False, stderr="docker not installed")
        log_stage("restart_suricata_container", "error", {"container_name": container_name}, result.model_dump(), error=result.stderr)
        return result

    if not _suricata_container_running(container_name):
        return _create_suricata_container(container_name)

    # 孤儿检测:suricata 虽然 running,但共享的 victim netns 已重建(旧 victim 被
    # docker rm -f 过)。此时 stop/start 无法恢复连接,直接重建挂到当前 victim。
    if not _suricata_netns_matches_victim(container_name):
        log_stage(
            "restart_suricata_container",
            "warn",
            {"container_name": container_name, "step": "orphan_rebuild"},
            error="suricata netns does not match current victim; rebuilding",
        )
        return _create_suricata_container(container_name)

    # clear + in-process reload: deleting eve.json then issuing
    # reopen-log-files gives Suricata a fresh log file (flushing the old fd,
    # which keeps writing to the unlinked inode), so get_eve_log_offset() /
    # validate_rule_set cannot pick up alerts from the previous iteration.
    # reload-rules re-reads the -S rules file into the running engine.
    clear_suricata_logs_in_container()
    result = reload_rules(container_name)
    log_stage(
        "restart_suricata_container",
        "ok" if result.success else "error",
        {"container_name": container_name, "step": "reload"},
        result.model_dump(),
        error=None if result.success else result.stderr,
    )
    return result


def _create_suricata_container(container_name: str = "") -> CompileResult:
    """rm -f(不存在时忽略错误)后用 docker run 重建 suricata。

    --network container:poc2rule-victim 等价于原 network_mode: service:victim。
    适用于:延迟启动、孤儿清理、victim 被 mock 重建导致 suricata 停止、
    start 失败(start 返回 No such container)等场景。
    """
    container_name = container_name or get_runtime_context().suricata_container
    if _suricata_container_exists(container_name):
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
    run_args = _suricata_run_args()
    run_proc = subprocess.run(run_args, capture_output=True, text=True)
    result = CompileResult(success=run_proc.returncode == 0, stdout=run_proc.stdout, stderr=run_proc.stderr)
    log_stage(
        "restart_suricata_container",
        "ok" if result.success else "error",
        {"container_name": container_name, "step": "create"},
        result.model_dump(),
        error=None if result.success else result.stderr,
    )
    time.sleep(5)
    return result
