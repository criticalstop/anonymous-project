from __future__ import annotations

import json
import subprocess
import uuid

from app.config import settings
from app.logging_utils import log_stage
from app.models import MockJudgeInput, MockJudgeResult, MockStubKind

MOCK_JUDGE_PREFIX = "poc2rule-mock-judge-"
JUDGE_NETWORK_PREFIX = "poc2rule-"


def _truncate(value: str, limit: int = 500) -> str:
    value = (value or "").strip()
    if len(value) <= limit:
        return value
    return value[: limit // 2] + "\n...[truncated]...\n" + value[-limit // 2 :]


def _normalize_newlines(value: str) -> str:
    """Decode literal backslash escapes in banner text to real bytes and fold CRLF to LF.

    LLM tool args frequently carry double-escaped newlines ('220 fake-ftp\\\\r\\\\n'),
    which must be compared against the stub's real CRLF/LF bytes.
    """
    value = (value or "")
    value = value.replace("\\\\", "\\")          # '\\\\' (2 backslashes) -> '\\'
    value = value.replace("\\r\\n", "\n")
    value = value.replace("\\r", "\n")
    value = value.replace("\\n", "\n")
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return value


def _run_one_shot_image(image: str, docker_network: str, command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    judge_name = f"{MOCK_JUDGE_PREFIX}{uuid.uuid4().hex[:8]}"
    args = ["docker", "run", "--rm", "--name", judge_name, "--network", docker_network, image, *command]
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout_seconds)


def _run_probe_with_dns_retry(image: str, docker_network: str, command: list[str], timeout_seconds: int, retries: int = 3, delay: float = 3.0) -> subprocess.CompletedProcess[str] | None:
    """Run a one-shot probe, retrying on DNS EAI_AGAIN (Docker embedded DNS can be briefly
    stale right after a same-named container is recreated)."""
    import time

    last = None
    for attempt in range(retries):
        try:
            proc = _run_one_shot_image(image, docker_network, command, timeout_seconds)
        except Exception as exc:
            last = None
            return last  # hard failure (docker daemon issue), not transient
        if proc.returncode == 0 or "Try again" not in (proc.stderr or ""):
            return proc
        last = proc
        time.sleep(delay)
    return last


def build_l4_probe_command(
    host: str,
    port: int,
    kind: str,
    timeout_seconds: int,
) -> str:
    if kind == MockStubKind.udp_socket.value:
        return f"nc -zuvw {int(timeout_seconds)} {host} {int(port)}"
    return f"nc -zvw {int(timeout_seconds)} {host} {int(port)}"


def probe_l4(
    docker_network: str,
    host: str,
    port: int,
    kind: str = MockStubKind.tcp_socket.value,
    timeout_seconds: int = 5,
) -> dict:
    """L4 probe: netshoot nc TCP/UDP port check."""
    if not docker_network.startswith(JUDGE_NETWORK_PREFIX):
        return {"ok": False, "failure_reason": "docker network must start with poc2rule-"}
    probe_command = ["sh", "-c", build_l4_probe_command(host, port, kind, timeout_seconds)]
    proc = _run_probe_with_dns_retry(settings.env_judge_image, docker_network, probe_command, timeout_seconds + 10)
    if proc is None:
        return {"ok": False, "failure_reason": "probe could not run"}
    if proc.returncode != 0:
        return {"ok": False, "failure_reason": _truncate(proc.stderr or proc.stdout or f"exit {proc.returncode}")}
    return {"ok": True, "output": _truncate(proc.stdout)}


def probe_l7(
    docker_network: str,
    host: str,
    port: int,
    kind: str,
    expected_banner: str = "",
    timeout_seconds: int = 10,
) -> dict:
    """L7 probe: HTTP -> curl; TCP/UDP -> single nc interaction reading a banner."""
    if not docker_network.startswith(JUDGE_NETWORK_PREFIX):
        return {"ok": False, "failure_reason": "docker network must start with poc2rule-"}
    if kind == MockStubKind.http_server.value:
        url = f"http://{host}:{int(port)}/"
        probe_command = ["sh", "-c", f"curl -fsS --max-time {int(timeout_seconds)} {url}"]
    elif kind == MockStubKind.udp_socket.value:
        probe_command = ["sh", "-c", f"(printf '\\n' | timeout {int(timeout_seconds)} nc -u -w {int(timeout_seconds)} {host} {int(port)}) 2>&1 | head -c 512"]
    else:
        # Send one empty line and capture the server's first response (banner).
        probe_command = ["sh", "-c", f"(printf '\\n' | timeout {int(timeout_seconds)} nc -w {int(timeout_seconds)} {host} {int(port)}) 2>&1 | head -c 512"]
    proc = _run_probe_with_dns_retry(settings.env_judge_image, docker_network, probe_command, timeout_seconds + 10)
    if proc is None:
        return {"ok": False, "failure_reason": "probe could not run"}
    output = _truncate(proc.stdout)
    if (
        proc.returncode != 0
        and not (kind == MockStubKind.udp_socket.value and not expected_banner)
    ):
        return {"ok": False, "failure_reason": _truncate(proc.stderr or output or f"exit {proc.returncode}")}
    if expected_banner:
        expected_norm = _normalize_newlines(expected_banner).strip()
        output_norm = _normalize_newlines(output)
        if expected_norm and expected_norm not in output_norm:
            return {
                "ok": False,
                "failure_reason": f"expected banner {expected_banner!r} not observed (got {output[:120]!r})",
                "output": output,
            }
    return {"ok": True, "output": output}


def smoke_interaction(
    docker_network: str,
    host: str,
    port: int,
    kind: str = MockStubKind.tcp_socket.value,
    interaction_script: str = "",
    per_step_timeout_seconds: int = 30,
) -> dict:
    """Run a minimal send/recv sequence against the stub.

    interaction_script is a JSON list of steps: [{"send": "...", "expect": "...", "timeout": 5}].
    The client is a python:3.11-slim one-shot container (already required as mock_virtual_image).
    """
    if not docker_network.startswith(JUDGE_NETWORK_PREFIX):
        return {"ok": False, "failure_reason": "docker network must start with poc2rule-"}
    if not interaction_script:
        return {"ok": False, "failure_reason": "interaction_script is empty; cannot smoke test"}

    try:
        steps = json.loads(interaction_script)
        if not isinstance(steps, list) or not steps:
            return {"ok": False, "failure_reason": "interaction_script must be a non-empty JSON list"}
    except (json.JSONDecodeError, TypeError):
        return {"ok": False, "failure_reason": "interaction_script is not valid JSON"}

    # Build a small python client that replays the sequence.
    steps_literal = json.dumps(steps, ensure_ascii=False)
    client = (
        "import socket,sys,json,time\n"
        "steps=json.loads(" + repr(steps_literal) + ")\n"
        f"kind={kind!r}\n"
        "if kind=='udp_socket':\n"
        f"    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(({host!r},{int(port)}))\n"
        "else:\n"
        f"    s=socket.create_connection(({host!r},{int(port)}),timeout=10)\n"
        "s.settimeout(10)\n"
        "for i,step in enumerate(steps):\n"
        "    send=step.get('send','')\n"
        "    expect=step.get('expect','')\n"
        "    if send:\n"
        "        s.sendall(send.encode('latin-1'))\n"
        "    if expect:\n"
        "        data=b''\n"
        "        deadline=time.time()+float(step.get('timeout',5))\n"
        "        while expect not in data.decode('latin-1','replace') and time.time()<deadline:\n"
        "            chunk=s.recv(4096)\n"
        "            if not chunk: break\n"
        "            data+=chunk\n"
        "        got=data.decode('latin-1','replace')\n"
        "        if expect not in got:\n"
        "            print(json.dumps({'step':i,'expected':expect,'got':got[:200],'ok':False}))\n"
        "            sys.exit(1)\n"
        "print(json.dumps({'ok':True,'steps':len(steps)}))\n"
    )
    probe_command = ["python", "-c", client]
    proc = _run_probe_with_dns_retry(settings.mock_virtual_image, docker_network, probe_command, per_step_timeout_seconds + 10)
    if proc is None:
        return {"ok": False, "failure_reason": "smoke probe could not run"}
    output = _truncate(proc.stdout)
    if proc.returncode != 0:
        return {"ok": False, "failure_reason": _truncate(proc.stderr or output or f"exit {proc.returncode}"), "output": output}
    return {"ok": True, "output": output}


def read_victim_logs(container: str, tail: int = 200) -> dict:
    """Read the tail of the mock victim container logs to confirm it handled smoke traffic."""
    try:
        proc = subprocess.run(
            ["docker", "logs", "--tail", str(min(max(int(tail), 1), 1000)), container],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as exc:
        return {"ok": False, "failure_reason": str(exc)}
    return {"ok": proc.returncode == 0, "stdout": _truncate(proc.stdout or ""), "stderr": _truncate(proc.stderr or "")}


async def judge_mock(payload: MockJudgeInput) -> MockJudgeResult:
    """Run the deterministic L4/L7/smoke gate used before PoC execution.

    Semantic request/payload decisions are made later by ``poc_judge``.
    """
    log_stage(
        "agent_mock_judge_input",
        "ok",
        {
            "poc_label": payload.poc_label,
            "listen_port": payload.listen_port,
            "stub_kind": payload.stub_kind,
            "expected_banner": payload.expected_banner,
            "has_interaction_script": bool(payload.interaction_script),
        },
        compact=True,
    )
    l4 = probe_l4(
        payload.docker_network,
        payload.victim_container_name,
        payload.listen_port,
        kind=payload.stub_kind.value,
        timeout_seconds=min(settings.mock_judge_per_step_timeout, 10),
    )
    if not l4.get("ok"):
        output = MockJudgeResult(
            status="failed",
            summary="mock port is not reachable",
            failed_step="l4",
            failure_reason=str(l4.get("failure_reason") or "L4 probe failed"),
            request_fix="Start or repair the mock stub so its declared port accepts connections.",
        )
    else:
        l7 = probe_l7(
            payload.docker_network,
            payload.victim_container_name,
            payload.listen_port,
            kind=payload.stub_kind.value,
            expected_banner=payload.expected_banner,
            timeout_seconds=settings.mock_judge_per_step_timeout,
        )
        if not l7.get("ok"):
            output = MockJudgeResult(
                status="failed",
                summary="mock protocol probe failed",
                l4_ok=True,
                failed_step="l7",
                failure_reason=str(l7.get("failure_reason") or "L7 probe failed"),
                request_fix=(
                    "Repair the mock's first protocol response/banner to match "
                    "the declared stub metadata."
                ),
            )
        else:
            smoke = smoke_interaction(
                payload.docker_network,
                payload.victim_container_name,
                payload.listen_port,
                kind=payload.stub_kind.value,
                interaction_script=payload.interaction_script,
                per_step_timeout_seconds=payload.per_step_timeout_seconds,
            )
            if not smoke.get("ok"):
                output = MockJudgeResult(
                    status="failed",
                    summary="mock smoke interaction failed",
                    l4_ok=True,
                    l7_ok=True,
                    failed_step="smoke",
                    failure_reason=str(
                        smoke.get("failure_reason") or "smoke interaction failed"
                    ),
                    request_fix=(
                        "Repair the mock interaction sequence so each declared "
                        "send receives the expected response."
                    ),
                )
            else:
                output = MockJudgeResult(
                    status="success",
                    summary="L4, L7, and smoke checks passed",
                    l4_ok=True,
                    l7_ok=True,
                    smoke_ok=True,
                )
    log_stage("agent_mock_judge_output", "ok", output_data=output.model_dump(), compact=True)
    return output
