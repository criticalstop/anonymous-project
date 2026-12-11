from __future__ import annotations

import os
import json
import py_compile
import re
import shlex
import shutil
import subprocess
import textwrap
import time
import traceback
from pathlib import Path

from app.config import settings
from app.logging_utils import log_stage
from app.models import CompileResult, PocExecutionPlan, ValidationResult, VictimCaptureResult
from app.runtime_context import get_runtime_context
from app.tools.suricata_alerts import wait_for_new_alerts
from app.tools.suricata_compiler import flush_suricata_logs

class FatalPocExecutionError(RuntimeError):
    pass


ATTACKER_CONTAINER_POC_DIR = "/workspace/pocs"
CAPTURE_WAIT_SECONDS = 2
CAPTURE_HEAD_BYTES = 4096
CAPTURE_TAIL_BYTES = 4096
CAPTURE_TRUNCATION_MARKER = "\n[... capture truncated ...]\n"
CAPTURE_ATTACH_SECONDS = 1
_SID_RE = re.compile(r"sid\s*:\s*(\d+)\s*;", re.IGNORECASE)
_CVE_REFERENCE_RE = re.compile(
    r"reference\s*:\s*cve\s*,\s*(?:CVE-)?(\d{4}-\d+)\s*;",
    re.IGNORECASE,
)


def _alert_seen_in_eve(line: str) -> bool:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return False
    return payload.get("event_type") == "alert"


def validate_raw_http(poc_file: Path) -> bool:
    with open(str(poc_file), "r") as fp:
        lines = fp.readlines()
        lines = list(filter(lambda x: not x.startswith("#"), lines))
        if not lines:
            return False

        request_line = lines[0]
        match = re.match(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+\S+\s+HTTP/(1\.[01]|2\.0|3)$", request_line)
        if not match:
            return False

        empty_line_found = False
        for line in lines[1:]:
            if line.strip() == "":
                empty_line_found = True
                break
            if ":" not in line:
                return False

        return empty_line_found


def validate_python_file(poc_file: Path) -> bool:
    if shutil.which("file") is None:
        message = "file command not installed"
        log_stage("poc_format_validation", "error", {"path": str(poc_file)}, error=message)
        return False

    probe = subprocess.run(["file", "-b", str(poc_file)], capture_output=True, text=True)
    output = (probe.stdout or probe.stderr).strip()
    if probe.returncode != 0:
        message = f"file command failed: {output}"
        log_stage("poc_format_validation", "error", {"path": str(poc_file)}, error=message)
        return False

    if "python" not in output.lower():
        return False
    return True


_BODY_METHODS = {"POST", "PUT", "PATCH"}

# Raw-socket HTTP client embedded into every generated rawhttp PoC. http.client
# sends the request path VERBATIM: requests/urllib3>=2 and httpx both normalize
# dot-segments in the path (//static/../../../a/../etc/passwd -> /etc/passwd),
# destroying path-traversal payloads before they reach the wire — this wrapper
# does not (verified with ngrep: literal "../" survives end-to-end).
_HTTP_WRAPPER_SRC = (
    "import http.client\n"
    "from urllib.parse import urlparse\n"
    "\n"
    "class HttpWrapper:\n"
    '    """Path-preserving HTTP client (stdlib only)."""\n'
    "\n"
    "    def parse_url(self, url):\n"
    "        p_url = urlparse(url)\n"
    "        host = p_url.hostname\n"
    '        port = p_url.port or (443 if p_url.scheme == "https" else 80)\n'
    '        path = p_url.path or "/"\n'
    "        if p_url.query:\n"
    '            path += "?" + p_url.query\n'
    "        return host, port, path\n"
    "\n"
    "    def request(self, url, method, headers=None, data=None):\n"
    "        host, port, path = self.parse_url(url)\n"
    "        conn = http.client.HTTPConnection(host, port)\n"
    "        try:\n"
    "            conn.request(method, path, data, headers or {})\n"
    "            return conn.getresponse()\n"
    "        finally:\n"
    "            conn.close()\n"
)


def convert_rawhttp_to_requests(raw_data) -> str:
    from http_parse import parse

    parsed_req = parse(raw_data)
    method = (parsed_req.method or "GET").upper()
    request_path = parsed_req.path or "/"
    if not request_path.startswith("/"):
        request_path = f"/{request_path}"
    # Preserve the original request-target exactly. The base URL contributes no
    # trailing slash, otherwise a normal "/cms/..." path becomes "//cms/...".
    url = f"http://victim:8000{request_path}"
    headers = dict(parsed_req.headers)

    if method in _BODY_METHODS:
        body_literal = str(parsed_req.body.encode("utf-8")).removeprefix("b'").removesuffix("'")
        call_block = textwrap.dedent(f"""
            data = b'''{body_literal}'''
            wrapper = HttpWrapper()
            response = wrapper.request(
                url={url!r},
                method={method!r},
                headers={headers!r},
                data=data,
            )

            print(f"Status Code: {{response.status}}")
            print(response.read().decode('utf-8', errors='replace'))
        """).strip()
    else:
        call_block = textwrap.dedent(f"""
            wrapper = HttpWrapper()
            response = wrapper.request(
                url={url!r},
                method={method!r},
                headers={headers!r},
            )

            print(f"Status Code: {{response.status}}")
            print(response.read().decode('utf-8', errors='replace'))
        """).strip()
    return f"{_HTTP_WRAPPER_SRC}\n\n{call_block}\n"

def _build_python_command(script_path: str = "/workspace/generated_poc.py", execution_command: str = "") -> list[str]:
    if not execution_command:
        return ["python", script_path]

    tokens = shlex.split(execution_command)
    if not tokens:
        return ["python", script_path]

    rewritten: list[str] = ["python", script_path]
    flag = False
    for index, token in enumerate(tokens):
        if index == 0 and re.match(r"python\d?",token): #python bin path
            flag = True
            continue
        if index == 1 and flag: #poc path
            continue
        rewritten.append(token)
    return rewritten


def build_effective_python_command(
    poc_path: str | Path,
    execution_command: str = "",
) -> str:
    """Return the exact command executed inside the attacker container.

    ``execution_command`` remains the reusable CLI argument tail. An empty tail
    is valid for a no-argument PoC and normalizes to ``python <script>``.
    """
    container_poc_path = f"{ATTACKER_CONTAINER_POC_DIR}/{Path(poc_path).name}"
    return shlex.join(_build_python_command(container_poc_path, execution_command))


def _coerce_poc_path(poc_path: str | Path) -> Path:
    path = Path(poc_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _get_container_poc_path(poc_path: str | Path) -> str:
    poc_file = _coerce_poc_path(poc_path)
    return f"{ATTACKER_CONTAINER_POC_DIR}/{poc_file.name}"


def _requirements_file(poc_path: str | Path) -> Path:
    poc_file = _coerce_poc_path(poc_path)
    return poc_file.with_name(f"{poc_file.stem}.requirements.txt")


def _attacker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", get_runtime_context().attacker_container],
        capture_output=True,
        text=True,
    )
    return probe.returncode == 0 and probe.stdout.strip() == "true"


def _victim_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", get_runtime_context().victim_container],
        capture_output=True,
        text=True,
    )
    return probe.returncode == 0 and probe.stdout.strip() == "true"


def _normalize_requirement(line: str) -> str:
    cleaned = line.strip()
    if not cleaned or cleaned.startswith("#"):
        return ""
    if ";" in cleaned:
        cleaned = cleaned.split(";", 1)[0].strip()
    for separator in ("==", ">=", "<=", "~=", "!=", ">", "<"):
        if separator in cleaned:
            cleaned = cleaned.split(separator, 1)[0].strip()
            break
    if "[" in cleaned:
        cleaned = cleaned.split("[", 1)[0].strip()
    return cleaned


def get_eve_log_offset() -> int:
    eve_log = get_runtime_context().logs_dir / "suricata" / "eve.json"
    if not eve_log.exists():
        return 0
    return eve_log.stat().st_size


def compile_poc_file(poc_path: str | Path) -> CompileResult:
    poc_file = _coerce_poc_path(poc_path)

    success = True
    stdout = ""
    stderr = ""

    try:
        py_compile.compile(str(poc_file), doraise=True)
    except py_compile.PyCompileError as e:
        success = False
        stderr = str(e)
    except Exception:
        success = False
        stderr = traceback.format_exc()

    result = CompileResult(success=success, stdout=stdout, stderr=stderr)
    log_stage(
        "compile_poc_file",
        "ok" if result.success else "error",
        {"path": str(poc_file)},
        result.model_dump(),
        error=None if result.success else result.stderr,
    )
    return result


def infer_poc_dependencies_from_file(poc_file: str | Path) -> list[str]:
    poc_file = _coerce_poc_path(poc_file)
    requirements_file = _requirements_file(poc_file)
    if requirements_file.exists():
        requirements_file.unlink()

    command = [
        #TODO 修改硬编码的python环境
        os.path.abspath(Path(settings.python_env_path)/Path("bin/pipreqs")) if settings.python_env_path else "pipreqs",
        str(poc_file.parent),
        "--force",
        "--savepath",
        str(requirements_file),
        "--encoding",
        "utf-8",
    ]
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        log_stage(
            "infer_poc_dependencies",
            "error",
            {"path": str(poc_file)},
            {"stdout": proc.stdout, "stderr": proc.stderr},
            error=proc.stderr or proc.stdout,
        )
        return []

    if not requirements_file.exists():
        log_stage("infer_poc_dependencies", "ok", {"path": str(poc_file)}, {"dependencies": []})
        return []

    dependencies = []
    for line in requirements_file.read_text(encoding="utf-8").splitlines():
        normalized = _normalize_requirement(line)
        if normalized:
            dependencies.append(normalized)
    dependencies = list(dict.fromkeys(dependencies))
    log_stage("infer_poc_dependencies", "ok", {"path": str(poc_file)}, {"dependencies": dependencies})
    return dependencies


def run_poc_in_attacker(poc_file: str | Path, execution_plan: PocExecutionPlan, execution_command: str = "") -> ValidationResult:
    runtime = get_runtime_context()
    if shutil.which("docker") is None:
        result = ValidationResult(success=False, stderr="docker not installed", failure_reason="docker_missing")
        log_stage("run_poc_in_attacker", "error", {"execution_plan": execution_plan.model_dump(), "execution_command": execution_command}, result.model_dump(), error=result.stderr)
        return result

    if not _attacker_available():
        result = ValidationResult(
            success=False,
            stderr=f"attacker container {runtime.attacker_container} is not running; run docker compose up -d",
            failure_reason="attacker_unavailable",
            container_name=runtime.attacker_container,
        )
        log_stage("run_poc_in_attacker", "error", {"execution_plan": execution_plan.model_dump(), "execution_command": execution_command}, result.model_dump(), error=result.stderr)
        return result

    container_poc_path = _get_container_poc_path(poc_file)

    python_command = _build_python_command(container_poc_path, execution_command)

    command = [
        "docker",
        "exec",
        "-e", "http_proxy=",
        "-e", "https_proxy=",
        "-e", "all_proxy=",
        "-e", "HTTP_PROXY=",
        "-e", "HTTPS_PROXY=",
        "-e", "ALL_PROXY=",
        runtime.attacker_container,
        "sh", "-lc", shlex.join(python_command),
    ]
    proc = subprocess.run(command, capture_output=True, text=True)
    result = ValidationResult(
        success=proc.returncode == 0,
        poc_executed=proc.returncode == 0,
        stdout=proc.stdout,
        stderr=proc.stderr,
        missing_dependencies=[],
        failure_reason="",
        container_name=runtime.attacker_container,
    )
    log_stage(
        "run_poc_in_attacker",
        "ok" if result.success else "error",
        {"execution_plan": execution_plan.model_dump(), "execution_command": python_command, "poc_file": str(poc_file), "container_poc_path": container_poc_path, "command": command},
        result.model_dump(),
        error=None if result.success else result.stderr,
    )
    return result


def install_poc_dependencies(dependencies: list[str]) -> None:
    if not dependencies:
        return

    if not _attacker_available():
        log_stage(
            "install_poc_dependencies",
            "error",
            {"dependencies": dependencies},
            error=f"attacker container {get_runtime_context().attacker_container} is not running",
        )
        return

    log_stage("install_poc_dependencies", "info", {"dependencies": dependencies})

    command = [
        "docker",
        "exec",
        "-e", "http_proxy=",
        "-e", "https_proxy=",
        "-e", "all_proxy=",
        "-e", "HTTP_PROXY=",
        "-e", "HTTPS_PROXY=",
        "-e", "ALL_PROXY=",
        get_runtime_context().attacker_container,
        "pip",
        "install",
        "-i",
        "https://pypi.tuna.tsinghua.edu.cn/simple",
    ] + dependencies

    try:
        proc = subprocess.run(command, capture_output=True, text=True)
        if proc.returncode != 0:
            log_stage("install_poc_dependencies", "error", {"dependencies": dependencies}, error=proc.stderr)
        else:
            log_stage("install_poc_dependencies", "ok", {"dependencies": dependencies, "output": proc.stdout})
    except Exception as e:
        log_stage("install_poc_dependencies", "error", {"dependencies": dependencies}, error=str(e))


def _trim_capture_output(output: str) -> str:
    if not output:
        return ""
    # ngrep 在未抓到包时也会输出启动横幅 + 统计行(0 received, 0 matched)。
    # 若统计行显示 received=0,说明 victim 根本没收到流量,返回空而非把横幅当 payload。
    if re.search(r"^\s*0 received, \d+ matched\s*$", output, re.MULTILINE):
        return ""
    text = output.strip()
    if len(text) <= CAPTURE_HEAD_BYTES + CAPTURE_TAIL_BYTES:
        return text
    head = text[:CAPTURE_HEAD_BYTES].rstrip()
    tail = text[-CAPTURE_TAIL_BYTES:].lstrip()
    return f"{head}{CAPTURE_TRUNCATION_MARKER}{tail}"


def capture_payload_on_victim(victim_port: int = 8000) -> VictimCaptureResult:
    runtime = get_runtime_context()
    if shutil.which("docker") is None:
        result = VictimCaptureResult(stderr="docker not installed", failure_reason="docker_missing")
        log_stage("capture_payload_on_victim", "error", error=result.stderr)
        return result

    if not _victim_available():
        result = VictimCaptureResult(
            stderr=f"victim container {runtime.victim_container} is not running; run docker compose up -d",
            failure_reason="victim_unavailable",
        )
        log_stage("capture_payload_on_victim", "error", error=result.stderr)
        return result

    command = [
        "docker",
        "exec",
        runtime.victim_container,
        "sh",
        "-lc",
        f"stdbuf -oL -eL timeout -s INT {CAPTURE_WAIT_SECONDS + 3} ngrep -W byline -d eth0 -t \".*\" port {victim_port}",
    ]
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    capture_stdout, capture_stderr = proc.communicate(timeout=CAPTURE_WAIT_SECONDS + 5)
    payload_excerpt = _trim_capture_output(capture_stdout or "")
    result = VictimCaptureResult(
        payload_received=bool(payload_excerpt),
        payload_excerpt=payload_excerpt,
        stdout=capture_stdout or "",
        stderr=capture_stderr or "",
        failure_reason="" if payload_excerpt else "no_http_payload_captured_on_victim",
    )
    log_stage(
        "capture_payload_on_victim",
        "ok" if result.payload_received else "error",
        {"command": command},
        result.model_dump(),
        error=None if result.payload_received else result.failure_reason,
    )
    return result


def run_poc_in_attacker_with_capture(poc_path: str | Path, execution_plan: PocExecutionPlan, execution_command: str = "", victim_port: int = 8000) -> tuple[ValidationResult, VictimCaptureResult]:
    runtime = get_runtime_context()
    if shutil.which("docker") is None:
        execution_result = ValidationResult(success=False, stderr="docker not installed", failure_reason="docker_missing")
        capture_result = VictimCaptureResult(stderr="docker not installed", failure_reason="docker_missing")
        log_stage("run_poc_in_attacker_with_capture", "error", {"execution_plan": execution_plan.model_dump(), "execution_command": execution_command}, {"execution": execution_result.model_dump(), "capture": capture_result.model_dump()}, error="docker not installed")
        return execution_result, capture_result

    if not _attacker_available():
        execution_result = ValidationResult(
            success=False,
            stderr=f"attacker container {runtime.attacker_container} is not running; run docker compose up -d",
            failure_reason="attacker_unavailable",
            container_name=runtime.attacker_container,
        )
        capture_result = VictimCaptureResult(failure_reason="attacker_unavailable")
        log_stage("run_poc_in_attacker_with_capture", "error", {"execution_plan": execution_plan.model_dump(), "execution_command": execution_command}, {"execution": execution_result.model_dump(), "capture": capture_result.model_dump()}, error=execution_result.stderr)
        return execution_result, capture_result

    if not _victim_available():
        execution_result = ValidationResult(success=False, stderr=f"victim container {runtime.victim_container} is not running", failure_reason="victim_unavailable", container_name=runtime.attacker_container)
        capture_result = VictimCaptureResult(stderr=execution_result.stderr, failure_reason="victim_unavailable")
        log_stage("run_poc_in_attacker_with_capture", "error", {"execution_plan": execution_plan.model_dump(), "execution_command": execution_command}, {"execution": execution_result.model_dump(), "capture": capture_result.model_dump()}, error=execution_result.stderr)
        return execution_result, capture_result

    container_poc_path = _get_container_poc_path(poc_path)

    python_command = _build_python_command(container_poc_path, execution_command)


    capture_command = [
        "docker",
        "exec",
        runtime.victim_container,
        "sh",
        "-lc",
        f"stdbuf -oL -eL timeout -s INT {CAPTURE_ATTACH_SECONDS + CAPTURE_WAIT_SECONDS + 5} ngrep -W byline -d eth0 -t \".*\" port {victim_port}",
    ]
    capture_proc = subprocess.Popen(capture_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(CAPTURE_ATTACH_SECONDS)

    attacker_command = [
        "docker",
        "exec",
        "-e", "http_proxy=",
        "-e", "https_proxy=",
        "-e", "all_proxy=",
        "-e", "HTTP_PROXY=",
        "-e", "HTTPS_PROXY=",
        "-e", "ALL_PROXY=",
        runtime.attacker_container,
        "sh", "-lc", shlex.join(python_command),
    ]
    execution_proc = subprocess.run(attacker_command, capture_output=True, text=True)
    execution_result = ValidationResult(
        success=execution_proc.returncode == 0,
        poc_executed=execution_proc.returncode == 0,
        stdout=execution_proc.stdout,
        stderr=execution_proc.stderr,
        missing_dependencies=[],
        failure_reason="",
        container_name=runtime.attacker_container,
    )

    time.sleep(CAPTURE_WAIT_SECONDS)

    capture_stdout, capture_stderr = capture_proc.communicate(timeout=CAPTURE_WAIT_SECONDS + 5)

    payload_excerpt = _trim_capture_output(capture_stdout or "")
    capture_result = VictimCaptureResult(
        payload_received=bool(payload_excerpt),
        payload_excerpt=payload_excerpt,
        stdout=capture_stdout or "",
        stderr=capture_stderr or "",
        failure_reason="" if payload_excerpt else "no_http_payload_captured_on_victim",
    )

    log_stage(
        "run_poc_in_attacker_with_capture",
        "ok" if execution_result.success and capture_result.payload_received else "error",
        {"execution_plan": execution_plan.model_dump(), "execution_command": python_command, "poc_file": str(poc_path), "container_poc_path": container_poc_path, "attacker_command": attacker_command, "capture_command": capture_command},
        {"execution": execution_result.model_dump(), "capture": capture_result.model_dump()},
        error=None if execution_result.success and capture_result.payload_received else (execution_result.stderr or capture_result.failure_reason),
    )
    return execution_result, capture_result



def _rule_cve_reference_index(rule_text: str) -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for line in rule_text.splitlines():
        if not line.strip().startswith("alert "):
            continue
        sid_match = _SID_RE.search(line)
        if not sid_match:
            continue
        cves = {
            f"CVE-{value.upper()}"
            for value in _CVE_REFERENCE_RE.findall(line)
        }
        if cves:
            index[sid_match.group(1)] = cves
    return index


def validate_rule_set_from_attacker(
    rule_text: str,
    execution_result: ValidationResult,
    start_offset: int = 0,
    expect_hit: bool = True,
    expected_cve_id: str = "",
) -> ValidationResult:
    eve_log = get_runtime_context().logs_dir / "suricata" / "eve.json"
    flush_suricata_logs()
    sid_to_cves = _rule_cve_reference_index(rule_text)

    def alert_matches_expectation(alerts: list[dict]) -> bool:
        for alert in alerts:
            sid = alert.get("alert", {}).get("signature_id")
            if not isinstance(sid, int):
                continue
            if (
                not expected_cve_id
                or expected_cve_id.upper()
                in sid_to_cves.get(str(sid), set())
            ):
                return True
        return False

    new_alerts, alert_wait_seconds = wait_for_new_alerts(
        eve_log,
        start_offset,
        timeout=settings.suricata_alert_timeout,
        predicate=alert_matches_expectation,
    )
    alert_records: list[tuple[int | None, str]] = []
    alert_sids: set[int] = set()
    for alert in new_alerts:
        # Collect every distinct firing sid so the planner can attribute alerts
        # to individual rules by reference:cve.
        sid = alert.get("alert", {}).get("signature_id")
        if isinstance(sid, int):
            alert_sids.add(sid)
        alert_records.append(
            (
                sid if isinstance(sid, int) else None,
                json.dumps(alert, ensure_ascii=False),
            )
        )

    matched_rule_cves = sorted({
        cve for sid in alert_sids for cve in sid_to_cves.get(str(sid), set())
    })
    if expected_cve_id:
        own_alert_sids = {
            sid for sid in alert_sids
            if expected_cve_id.upper() in sid_to_cves.get(str(sid), set())
        }
    else:
        own_alert_sids = set(alert_sids)
    cross_alert_sids = alert_sids - own_alert_sids
    alert_detected = bool(own_alert_sids) if expected_cve_id else bool(alert_sids)
    alert_excerpt = next(
        (
            text for sid, text in alert_records
            if sid in own_alert_sids
        ),
        next((text for _, text in alert_records), ""),
    )

    result = ValidationResult(
        success=execution_result.success and (alert_detected ^ (not expect_hit)),
        poc_executed=execution_result.poc_executed,
        alert_detected=alert_detected,
        alert_sids=sorted(alert_sids),
        expected_cve_id=expected_cve_id.upper(),
        own_alert_sids=sorted(own_alert_sids),
        cross_alert_sids=sorted(cross_alert_sids),
        matched_rule_cves=matched_rule_cves,
        alert_wait_seconds=alert_wait_seconds,
        stdout=execution_result.stdout,
        stderr=execution_result.stderr,
        alert_log_excerpt=alert_excerpt,
        missing_dependencies=execution_result.missing_dependencies,
        failure_reason=execution_result.failure_reason or ("" if alert_detected else "no matching reference:cve alert detected"),
        container_name=execution_result.container_name,
    )
    log_stage(
        "validate_poc_from_attacker" if expect_hit else "validate_neg_poc_from_attacker",
        "ok" if result.success else "error",
        {
            "rule": rule_text[:200],
            "start_offset": start_offset,
            "alert_wait_seconds": alert_wait_seconds,
        },
        result.model_dump(),
        error=None if result.success else result.failure_reason or result.stderr,
    )
    return result
