from __future__ import annotations

import json
import logging
import re
import subprocess
import time
import traceback
from pathlib import Path

from pydantic import ValidationError
from pydantic_ai import Agent, RunContext, UsageLimits
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.models import ModelSettings

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.agents.mock_judge_agent import build_l4_probe_command, judge_mock
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import build_tool_logging_hooks, log_stage
from app.models import (
    MockEnvDeps,
    MockEnvInput,
    MockEnvResult,
    MockJudgeInput,
    MockJudgeResult,
    MockStubKind,
)
from app.runtime_context import get_runtime_context

logger = logging.getLogger("poc2rule")


BUILD_PROMPT = """
You are mock_build_agent, the plan+execute agent for building a MINIMAL mock environment for one PoC.

Goal: let the (already refined) PoC complete its interaction up to the final attack step, nothing more.
- Do NOT simulate the real vulnerable software, do NOT restore real component versions.
- The one frame that carries the attack payload MUST be receivable (otherwise there is no traffic Suricata can detect).
- All other phases (auth, handshake, session setup, post-steps) may be answered with dummy tokens: dummy 200 OK, fake session id, fake banner, stubby auth response.
- If only one phase of the PoC is the attack, keep only that phase's reception and stub everything else.

Stub must use ONLY the Python standard library (the fixed mock image below has no Flask or pip dependencies):
- PoC speaks HTTP/HTTP-equivalent (requests/ftplib/urllib) -> emit an `http.server` based stub (any path -> 200 with a minimal body; reply expected banner/response on the attack endpoint).
- PoC uses a raw socket and needs a banner / recvuntil / protocol handshake -> emit a `socket` based stub that accept()s, sends the hardcoded banner bytes, then replies to subsequent protocol steps.

Workflow:
1. Use `write_workspace_file` / `read_workspace_file` / `list_workspace` to inspect the staged inputs (CVE summary + poc source only; there is NO vulnerability document) under the workspace.
2. Decide the stub kind based on the PoC protocol and CALL `register_stub_metadata` with stub_kind, expected_banner, and interaction_script (a JSON list of (send, expect, timeout) smoke steps) BEFORE running the container. The judge validates based on this metadata.
3. Write the stub source under the workspace (e.g. `mock_server.py`) with `write_workspace_file`.
4. Call `run_mock_container` to rebuild the job-scoped victim container running your stub on the target listen_port.
5. Call `probe_mock_port` to confirm the port is listening.
6. Call `judge_environment` for an independent L4/L7/smoke validation. Do NOT claim success unless the judge returns status="success".
7. If the judge returns failed with a `request_fix`, revise the stub (and re-register metadata if the protocol judgment changed) then re-run run_mock_container, within the interaction budget. Do not exceed the max iterations supplied in your deps.
8. Return exactly one MockEnvResult.

If `repair_feedback` is non-empty, this is a repair pass. Read the existing
workspace first, preserve the last working stub where possible, and change only
the behavior identified by the feedback. `repair_context` may contain the
judge verdict and captured exchange; use those concrete facts rather than
guessing. Do not redesign unrelated endpoints.

Constraints:
- Container and network names are supplied by the job runtime context.
- Image is fixed: {mock_virtual_image}.
- Only mount workspace files into the container.
- The stub MUST bind the required listen_port exactly (it is in your input). A socket stub must `s.bind(("0.0.0.0", <required_port>))`, an http.server stub must serve on that port. run_mock_container self-checks this and fails fast otherwise.
- The `expected_banner` you declare in register_stub_metadata MUST be the raw literal bytes the stub sends (no escape sequences): e.g. pass "220 fake-ftp\\r\\n" in the tool call as the string containing a real CR LF — do NOT write the two characters backslash-n. When in doubt, omit the trailing newline from expected_banner.
- Keep output compact. Do not dump raw docker logs.
""".strip()


def _safe_env_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip())
    return cleaned[:80] or "default"


def _workspace(cve_id: str, poc_label: str) -> Path:
    return get_runtime_context().mock_workspace_root / _safe_env_id(f"{cve_id}_{poc_label}")


def mock_workspace_dir(cve_id: str, poc_label: str) -> Path:
    """Public wrapper: workspace dir for a (cve_id, poc_label) mock build."""
    return _workspace(cve_id, poc_label)


def build_mock_container_run_args(
    stub_resolved: str,
    startup: list[str],
    container_name: str = "",
    network_name: str = "",
) -> list[str]:
    runtime = get_runtime_context()
    container_name = container_name or runtime.victim_container
    network_name = network_name or runtime.network_name
    return [
        "docker", "run", "-d",
        "--name", container_name,
        "--network", network_name,
        "--network-alias", "victim",
        "--network-alias", container_name,
        "-v", f"{stub_resolved}:/app/mock_server.py",
        settings.mock_virtual_image,
        "sh", "-lc", " ".join(startup),
    ]


def enforce_mock_judge_attempt_limit(deps: MockEnvDeps) -> None:
    limit = deps.interaction_limit
    if limit is not None and deps.judge_attempt_count >= limit:
        raise UsageLimitExceeded(
            f"mock judge iteration limit reached ({limit})"
        )


def _resolve_workspace_path(workspace: Path, relative_path: str) -> tuple[Path | None, str]:
    try:
        target = (workspace / relative_path).resolve()
        root = workspace.resolve()
        if root != target and root not in target.parents:
            return None, f"workspace path escape is not allowed. Current workspace:{root}"
        return target, ""
    except Exception as exc:
        return None, str(exc)


def _coerce_builder_output(output: str):
    try:
        return (MockEnvResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("mock_build: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_mock_build(deps: MockEnvDeps, raw: str) -> MockEnvResult:
    return MockEnvResult(
        success=False,
        failure_reason=raw[:500] if raw else "mock_build_agent returned unstructured output",
    )


def _judge_passed(item: MockJudgeResult | dict) -> bool:
    if isinstance(item, dict):
        return item.get("status") == "success" or (
            item.get("l4_ok") is True
            and item.get("l7_ok") is True
            and item.get("smoke_ok") is True
        )
    return item.status == "success" or (
        item.l4_ok and item.l7_ok and item.smoke_ok
    )


def _build_agent() -> Agent:
    agent = Agent(
        build_llm_model(),
        deps_type=MockEnvDeps,
        output_type=local_output_type(MockEnvResult),
        system_prompt=BUILD_PROMPT.format(mock_virtual_image=settings.mock_virtual_image),
        model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
        capabilities=[build_tool_logging_hooks("mock_build")],
        retries=3
    )

    @agent.tool
    def write_workspace_file(ctx: RunContext[MockEnvDeps], relative_path: str, content: str) -> dict:
        """Write a file under docker/mock_environment/<env-id>/ only."""
        workspace = Path(ctx.deps.workspace_path)
        target, error = _resolve_workspace_path(workspace, relative_path)
        if error or target is None:
            return {"ok": False, "error": error, "path": relative_path}
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            target.write_text(content, encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "error": str(exc), "path": str(target)}
        return {"ok": True, "path": str(target), "bytes": len(content.encode("utf-8"))}

    @agent.tool
    def read_workspace_file(ctx: RunContext[MockEnvDeps], relative_path: str, max_chars: int = 5000) -> dict:
        """Read a file under docker/mock_environment/<env-id>/ only."""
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

    @agent.tool
    def list_workspace(ctx: RunContext[MockEnvDeps], relative_path: str = ".", max_entries: int = 200) -> dict:
        """List files under docker/mock_environment/<env-id>/ only."""
        workspace = Path(ctx.deps.workspace_path)
        target, error = _resolve_workspace_path(workspace, relative_path)
        if error or target is None:
            return {"ok": False, "error": error, "path": relative_path, "tree": "", "entries": []}
        if not target.exists():
            return {"ok": False, "error": "path does not exist", "path": str(target), "tree": "", "entries": []}
        if not target.is_dir():
            return {"ok": True, "path": str(target), "tree": target.name, "entries": [target.name]}
        entries = []
        lines = [f"{target.name}/"]
        try:
            iterable = sorted(target.rglob("*"))
        except Exception as exc:
            return {"ok": False, "error": str(exc), "path": str(target), "tree": "", "entries": []}
        for count, item in enumerate(iterable):
            if count >= max_entries:
                lines.append("... [truncated]")
                break
            relative = item.relative_to(target)
            depth = len(relative.parts) - 1
            suffix = "/" if item.is_dir() else ""
            lines.append(f"{'    ' * depth}└── {relative.name}{suffix}")
            entries.append(str(relative) + suffix)
        return {"ok": True, "path": str(target), "tree": "\n".join(lines), "entries": entries}

    @agent.tool
    def register_stub_metadata(
        ctx: RunContext[MockEnvDeps],
        stub_kind: str = "http_server",
        expected_banner: str = "",
        interaction_script: str = "",
    ) -> dict:
        """Declare the stub's protocol metadata BEFORE calling run_mock_container.

        stub_kind must be 'http_server' (HTTP, using the stdlib http.server), 'tcp_socket' (raw TCP banner), or 'udp_socket' (raw UDP datagram service).
        expected_banner: the exact bytes the stub sends first (e.g. '220 fake-ftp\\r\\n').
        interaction_script: JSON list of smoke steps, e.g.
            [{"send": "USER anonymous\\r\\n", "expect": "331", "timeout": 5},
             {"send": "PASS x\\r\\n", "expect": "230", "timeout": 5}]
            Send may be empty to just await the banner.
        """
        if stub_kind not in {"http_server", "tcp_socket", "udp_socket"}:
            return {"ok": False, "error": "stub_kind must be 'http_server', 'tcp_socket', or 'udp_socket'"}
        ctx.deps.stub_kind = MockStubKind(stub_kind)
        ctx.deps.expected_banner = expected_banner
        ctx.deps.interaction_script = interaction_script
        return {"ok": True, "stub_kind": stub_kind, "expected_banner": expected_banner, "has_interaction_script": bool(interaction_script)}

    @agent.tool
    def run_mock_container(
        ctx: RunContext[MockEnvDeps],
        stub_kind: str,
        stub_source: str,
        listen_port: int = 0,
        startup_command: list[str] | None = None,
    ) -> dict:
        """Write the stub to the workspace and (re)start the job-scoped victim container.

        listen_port is forced to ctx.deps.listen_port (the caller-required port); a stub that
        binds a different port fails the built-in self-check immediately.
        """
        required_port = ctx.deps.listen_port or 8000
        workspace = Path(ctx.deps.workspace_path)
        stub_path = workspace / "mock_server.py"
        try:
            stub_path.write_text(stub_source, encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "failure_reason": f"write stub failed: {exc}"}

        # Only workspace files may be mounted.
        stub_resolved = str(stub_path.resolve())
        if not stub_resolved.startswith(str(get_runtime_context().mock_workspace_root.resolve())):
            return {"ok": False, "failure_reason": "stub file must be under docker/mock_environment"}

        startup = list(startup_command or ["python", "/app/mock_server.py"])
        try:
            kind = MockStubKind(stub_kind)
        except ValueError:
            return {"ok": False, "failure_reason": f"unsupported stub_kind: {stub_kind}"}
        ctx.deps.stub_kind = kind
        # Recreate victim container.
        try:
            subprocess.run(["docker", "rm", "-f", ctx.deps.container_name], capture_output=True, text=True, timeout=30)
            run_args = build_mock_container_run_args(
                stub_resolved,
                startup,
                container_name=ctx.deps.container_name,
                network_name=ctx.deps.network_name,
            )
            proc = subprocess.run(run_args, capture_output=True, text=True, timeout=120)
        except Exception as exc:
            return {"ok": False, "failure_reason": f"run_mock_container failed: {exc}"}
        if proc.returncode != 0:
            return {
                "ok": False,
                "failure_reason": f"docker run failed: {(proc.stderr or proc.stdout)[-1000:]}",
            }
        # 同名容器重建后 Docker 内嵌 DNS 需几秒稳定,冷却后再探活
        time.sleep(3)
        # 自检:stub 必须监听 required_port,否则立刻暴露端口不符
        probe = subprocess.run(
            ["docker", "run", "--rm", "--network", ctx.deps.network_name, settings.env_judge_image,
             "sh", "-c", build_l4_probe_command(ctx.deps.container_name, required_port, kind.value, 5)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if probe.returncode != 0:
            return {
                "ok": False,
                "failure_reason": f"stub is not listening on required port {required_port} (self-check failed): {(probe.stderr or probe.stdout)[-300:]}",
                "required_listen_port": required_port,
            }
        return {"ok": True, "container_name": ctx.deps.container_name, "listen_port": required_port, "image_name": settings.mock_virtual_image}

    @agent.tool
    def probe_mock_port(ctx: RunContext[MockEnvDeps], listen_port: int = 0, timeout_seconds: int = 10) -> dict:
        """Probe the mock victim's port from a one-shot netshoot container (port forced to deps.listen_port)."""
        required_port = ctx.deps.listen_port or int(listen_port) or 8000
        probe_command = build_l4_probe_command(
            ctx.deps.container_name,
            required_port,
            ctx.deps.stub_kind.value,
            int(timeout_seconds),
        )
        try:
            proc = subprocess.run(
                ["docker", "run", "--rm", "--network", ctx.deps.network_name, settings.env_judge_image,
                 "sh", "-c", probe_command],
                capture_output=True,
                text=True,
                timeout=timeout_seconds + 10,
            )
        except Exception as exc:
            return {"ok": False, "failure_reason": str(exc)}
        if proc.returncode != 0:
            return {"ok": False, "failure_reason": f"port {listen_port} not reachable on {ctx.deps.container_name}"}
        return {"ok": True, "listen_port": int(listen_port)}

    @agent.tool
    def read_victim_logs(ctx: RunContext[MockEnvDeps], tail: int = 200) -> dict:
        """Read the mock victim container logs."""
        try:
            proc = subprocess.run(
                ["docker", "logs", "--tail", str(min(max(int(tail), 1), 1000)), ctx.deps.container_name],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception as exc:
            return {"ok": False, "failure_reason": str(exc)}
        return {"ok": proc.returncode == 0, "stdout": (proc.stdout or "")[-1000:], "stderr": (proc.stderr or "")[-1000:]}

    @agent.tool
    async def judge_environment(ctx: RunContext[MockEnvDeps]) -> MockJudgeResult:
        """Independently validate the mock stub via L4/L7/smoke checks."""
        enforce_mock_judge_attempt_limit(ctx.deps)
        ctx.deps.judge_attempt_count += 1
        result = await judge_mock(
            MockJudgeInput(
                cve_description=ctx.deps.cve_description,
                poc_source=ctx.deps.poc_source,
                poc_label=ctx.deps.poc_label,
                victim_container_name=ctx.deps.container_name,
                docker_network=ctx.deps.network_name,
                listen_port=ctx.deps.listen_port,
                stub_kind=ctx.deps.stub_kind,
                expected_banner=ctx.deps.expected_banner,
                interaction_script=ctx.deps.interaction_script,
                workspace_path=ctx.deps.workspace_path,
                per_step_timeout_seconds=settings.mock_judge_per_step_timeout,
            )
        )
        ctx.deps.judge_history.append(result)
        return result

    return agent


def build_mock_agent_prompt(
    payload: MockEnvInput,
    deps: MockEnvDeps,
    workspace: Path,
) -> str:
    return json.dumps(
        {
            "workspace_path": str(workspace),
            "listen_port": deps.listen_port,
            "max_iterations": deps.interaction_limit,
            "interaction_timeout_seconds": deps.interaction_timeout_seconds,
            "repair_feedback": deps.repair_feedback,
            "repair_context": deps.repair_context,
            "poc_source": payload.poc_source,
            "poc_label": payload.poc_label,
            "cve_description": payload.cve_description,
            "suggested_environment_setup": payload.suggested_environment_setup.model_dump(),
            "suggested_environment_expectation": payload.suggested_environment_expectation.model_dump(),
            "vulnerability_document": (
                payload.vulnerability_document.model_dump()
                if payload.vulnerability_document
                else None
            ),
        },
        ensure_ascii=False,
        indent=2,
    )


async def build_mock_environment(payload: MockEnvInput) -> MockEnvResult:
    runtime = get_runtime_context()
    workspace = _workspace(payload.cve_id, payload.poc_label)
    workspace.mkdir(parents=True, exist_ok=True)

    inputs_dir = workspace / "inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)
    poc_target = inputs_dir / f"poc_{_safe_env_id(payload.poc_label)}.py"
    poc_target.write_text(payload.poc_source, encoding="utf-8")
    # mock 环境完全靠 CVE 描述 + PoC 搭建,不写 vulnerability_document.md。
    # vulnerability_intel 来自 websearch MCP,尚未接入主流程,故不落盘。

    deps = MockEnvDeps(
        workspace_path=str(workspace),
        container_name=runtime.victim_container,
        network_name=runtime.network_name,
        listen_port=payload.required_service_port or 8000,
        cve_description=payload.cve_description,
        poc_source=payload.poc_source,
        poc_label=payload.poc_label,
        stub_kind=MockStubKind.http_server,
        expected_banner="",
        interaction_script="",
        interaction_limit=payload.max_iterations,
        interaction_timeout_seconds=payload.interaction_timeout_seconds,
        repair_feedback=payload.repair_feedback,
        repair_context=payload.repair_context,
    )

    log_stage(
        "agent_mock_build_input",
        "ok",
        {
            "cve_id": payload.cve_id,
            "poc_label": payload.poc_label,
            "listen_port": deps.listen_port,
            "workspace_path": str(workspace),
            "max_iterations": deps.interaction_limit,
            "interaction_timeout_seconds": deps.interaction_timeout_seconds,
            "repair_feedback": deps.repair_feedback,
        },
        compact=True,
    )

    agent = _build_agent()
    try:
        output = await run_output_checked(
            agent,
            build_mock_agent_prompt(payload, deps, workspace),
            agent_name="mock_build",
            coerce=_coerce_builder_output,
            fallback=lambda raw: _failed_mock_build(deps, raw),
            deps=deps,
            usage_limits=UsageLimits(request_limit=settings.env_workflow_request_limit),
        )
    except UsageLimitExceeded:
        return MockEnvResult(success=False, container_name=deps.container_name, failure_reason="mock_build request limit reached")

    output.listen_port = output.listen_port or deps.listen_port
    output.plan_history = deps.plan_history
    output.judge_history = [
        (
            item.model_dump(mode="json")
            if hasattr(item, "model_dump")
            else item
        )
        for item in deps.judge_history
    ]
    if output.success and not any(
        _judge_passed(j)
        for j in output.judge_history
    ):
        output.success = False
        output.failure_reason = "mock environment success requires an independent judge verdict"
    if (
        deps.interaction_limit is not None
        and deps.interaction_count >= deps.interaction_limit
        and not output.success
    ):
        output.failure_reason = output.failure_reason or "configured mock-builder interaction limit reached"
    log_stage("agent_mock_build_output", "ok", output_data=output.model_dump(), compact=True)
    return output
