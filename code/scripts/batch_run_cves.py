from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = PROJECT_ROOT / "logs"
POC_DIR = PROJECT_ROOT / "docker" / "attacker" / "pocs"
RULES_PATH = PROJECT_ROOT / "docker" / "suricata" / "rules" / "generated.rules"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "batch_outputs"
DEFAULT_PREBUILT_POC_DIR = PROJECT_ROOT / "scripts" / "prebuilt_pocs"
DEFAULT_CVELIST_ROOT = PROJECT_ROOT / "cvelistV5" / "cves"
WORKFLOW_SUMMARY_MARKER = "workflow_summary="
USAGE_PREFIX = "#poc2rule-usage:"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Batch-run poc2rule for multiple CVEs and collect outputs.")
    parser.add_argument("cves", nargs="*", help="CVE IDs, e.g. CVE-2025-24813 2025-55182")
    parser.add_argument("--cve-file", help="Optional text file containing one CVE ID per line")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Directory for aggregated outputs")
    parser.add_argument("--python", default=sys.executable, help="Python executable used to run poc2rule")
    parser.add_argument("--enable-llm-judge", action="store_true", help="Pass --enable-llm-judge to poc2rule")
    parser.add_argument("--timeout", type=int, default=1800, help="Timeout seconds for each CVE run, default: 1800")
    parser.add_argument("--collect-only", action="store_true", help="Only collect existing per-CVE subdirectory outputs")
    parser.add_argument("--collect-dir", help="Existing batch run directory to collect, defaults to --output-dir")
    parser.add_argument("--poc-dir", default=str(DEFAULT_PREBUILT_POC_DIR), help="Directory of pre-converted goby pocs (prebuilt_pocs/<CVE>/poc_*.http)")
    parser.add_argument("--cvelist-root", default=str(DEFAULT_CVELIST_ROOT), help="cvelistV5/cves root used for --skip-missing-cves")
    parser.add_argument("--skip-missing-cves", action="store_true", help="Skip prebuilt-poc CVEs that are absent/rejected in cvelistV5 instead of running app.main")
    return parser.parse_args()


def normalize_cve(cve: str) -> str:
    cve = cve.strip()
    if not cve:
        return ""
    if not cve.upper().startswith("CVE-"):
        cve = f"CVE-{cve}"
    return cve.upper()


def load_cves(args: argparse.Namespace) -> list[str]:
    cves = [normalize_cve(cve) for cve in args.cves]
    if args.cve_file:
        cve_file = Path(args.cve_file)
        for line in cve_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                cves.append(normalize_cve(line))

    deduped: list[str] = []
    seen: set[str] = set()
    for cve in cves:
        if cve and cve not in seen:
            seen.add(cve)
            deduped.append(cve)
    if not deduped:
        raise SystemExit("No CVEs provided. Use positional CVEs or --cve-file.")
    return deduped

def clear_log_for_cve(cve: str) -> None:
    path = LOG_DIR / f"{cve}.log"
    if path.exists():
        path.write_text("")


def read_workflow_summaries(log_file: Path) -> list[dict[str, Any]]:
    if not log_file.exists():
        return []

    summaries: list[dict[str, Any]] = []
    for line in log_file.read_text(encoding="utf-8", errors="replace").splitlines():
        _, marker, payload = line.partition(WORKFLOW_SUMMARY_MARKER)
        if not marker:
            continue
        try:
            summaries.append(json.loads(payload))
        except json.JSONDecodeError:
            continue
    return summaries


def latest_summary_for_cve(log_file: Path, cve: str) -> dict[str, Any] | None:
    latest: dict[str, Any] | None = None
    for summary in read_workflow_summaries(log_file):
        if summary.get("cve_id", "").upper() == cve.upper():
            latest = summary
    return latest


LOG_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}")


def elapsed_seconds_from_log(log_file: Path) -> float | None:
    """Processing time (seconds) derived from the log's first-to-last timestamps.

    app.logging_utils writes each line as ``%(asctime)s | <level> | <message>``
    with asctime ``YYYY-MM-DD HH:MM:SS,mmm``. Reading the first and last line
    timestamps captures actual wall-clock work spent on this CVE (excluding the
    app subprocess's own startup/teardown and any pre/post batch bookkeeping).
    Returns None when the log has fewer than two timestamped lines.
    """
    if not log_file.exists():
        return None
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    with log_file.open(encoding="utf-8", errors="replace") as fp:
        for line in fp:
            m = LOG_TIMESTAMP_RE.match(line)
            if not m:
                continue
            try:
                ts = datetime.strptime(m.group(0), "%Y-%m-%d %H:%M:%S,%f")
            except ValueError:
                continue
            if first_ts is None:
                first_ts = ts
            last_ts = ts
    if first_ts is None or last_ts is None:
        return None
    return round((last_ts - first_ts).total_seconds(), 3)


def prebuilt_poc_paths(cve: str, args: argparse.Namespace) -> list[Path]:
    cve_dir = Path(args.poc_dir).resolve() / cve
    if not cve_dir.is_dir():
        return []
    return sorted(path for path in cve_dir.glob("poc_*") if path.is_file())


def cve_supported_by_cvelist(cve: str, args: argparse.Namespace) -> bool:
    """判定 CVE 是否存在于 cvelistV5 且可被 app.main 解析（与 CVEParser 路径规则一致）。"""
    match = re.search(r"cve-(\d{4})-(\d+)", cve.lower())
    if not match:
        return False
    record_path = (
        Path(args.cvelist_root)
        / match.group(1)
        / (match.group(2)[:-3] + "xxx")
        / f"{cve.upper()}.json"
    )
    if not record_path.exists():
        return False
    try:
        record = json.loads(record_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return False
    return bool(record.get("containers", {}).get("cna"))


def run_poc2rule(cve: str, args: argparse.Namespace) -> tuple[subprocess.CompletedProcess[str], bool, Path]:
    log_file = LOG_DIR / f"{cve}.log"
    cmd = [args.python, "-m", "app.main", "--cve", cve, "--log-name", log_file.name]
    if args.enable_llm_judge:
        cmd.append("--enable-llm-judge")
    for poc_path in prebuilt_poc_paths(cve, args):
        cmd.extend(["--poc-path", str(poc_path)])
    try:
        proc = subprocess.run(
            cmd,
            cwd=PROJECT_ROOT,
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout,
        )
        return proc, False, log_file
    except subprocess.TimeoutExpired as exc:
        _stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        _stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        proc = subprocess.CompletedProcess(
            args=cmd,
            returncode=124,
            stdout=_stdout,
            stderr=_stderr + f"\nTimeout after {args.timeout} seconds.\n",
        )
        return proc, True, log_file


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cve_to_sid(cve: str) -> str:
    digits = "".join(part for part in cve.upper().replace("CVE-", "").split("-") if part.isdigit())
    return digits or re.sub(r"\D", "", cve) or "1"


def rewrite_rule_sid(rule: str, cve: str) -> str:
    sid = cve_to_sid(cve)
    if "sid:" in rule:
        return re.sub(r"sid\s*:\s*\d+\s*;", f"sid:{sid};", rule, count=1)
    return rule.rstrip().rstrip(")") + f"; sid:{sid};)" if rule.strip() else ""


def poc_paths() -> list[Path]:
    if not POC_DIR.exists():
        return []
    return sorted(path for path in POC_DIR.glob("poc_*.py") if path.is_file())


def read_usage_from_poc(path: Path) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fp:
            first_line = fp.readline().strip()
    except OSError:
        return ""
    if first_line.startswith(USAGE_PREFIX):
        return first_line[len(USAGE_PREFIX):].strip()
    return ""


def collect_pocs(cve_dir: Path) -> list[dict[str, str]]:
    collected: list[dict[str, str]] = []
    for poc_path in poc_paths():
        target = cve_dir / poc_path.name
        shutil.copy2(poc_path, target)
        collected.append({
            "name": poc_path.name,
            "path": str(target),
            "kind": "negative" if "_neg_" in poc_path.name else "positive",
            "usage": read_usage_from_poc(target),
        })
    return collected


def extract_rule_text(summary: dict[str, Any] | None) -> str:
    if summary and summary.get("rules"):
        rules = [rule for rule in summary.get("rules", []) if isinstance(rule, str) and rule.strip()]
        if rules:
            return "\n".join(rules).strip()
    if RULES_PATH.exists():
        return RULES_PATH.read_text(encoding="utf-8", errors="replace").strip()
    return ""

def summarize_failure_reason(stderr: str, max_chars: int = 2000) -> str:
    """Distill a process stderr into the actual failure reason.

    ``proc.stderr`` is the full interpreter output: DeprecationWarning noise,
    module import lines, Suricata ``E:`` error lines, and finally the Python
    traceback.  Storing the whole thing verbatim in ``failure_reason`` bloats
    ``status.json`` (100K+ chars) and buries the real exception under library
    noise.  Extract the last ``Traceback (most recent call last):`` block and
    its final exception line; fall back to the last few non-empty lines when
    there is no traceback.
    """
    if not stderr:
        return ""
    lines = [ln for ln in stderr.splitlines() if ln.strip()]
    if not lines:
        return ""
    # Locate the last traceback block.
    tb_start = -1
    for i, ln in enumerate(lines):
        if ln.startswith("Traceback (most recent call last)"):
            tb_start = i
    if tb_start >= 0:
        # Within the block, find the last line that starts with a raise.
        tb_lines = lines[tb_start:]
    return "\n".join(tb_lines)[-max_chars:]

def analyze_summary(cve: str, summary: dict[str, Any] | None, proc: subprocess.CompletedProcess[str] | None = None, timed_out: bool = False) -> dict[str, Any]:
    prepared_pocs = (summary or {}).get("prepared_pocs") or []
    rule_compile_result = (summary or {}).get("rule_compile_result") or {}
    rule_validation_cases = (summary or {}).get("rule_validation_cases") or []
    rules = (summary or {}).get("rules") or []
    poc_candidates = (summary or {}).get("poc_candidates") or []

    positive_cases = [case for case in rule_validation_cases if case.get("kind") == "positive"]
    negative_cases = [case for case in rule_validation_cases if case.get("kind") == "negative"]

    poc_lookup_success = bool(poc_candidates)
    poc_validation_success = bool(prepared_pocs) and bool(positive_cases) and all(
        case.get("poc_executed") and case.get("alert_detected") for case in positive_cases
    )
    negative_generation_success = any((poc.get("negative_candidates") or []) for poc in prepared_pocs)
    negative_validation_success = bool(negative_cases) and all(
        case.get("poc_executed") and not case.get("alert_detected") for case in negative_cases
    )
    rule_generation_success = bool(rules)
    rule_compile_success = rule_compile_result.get("success") is True
    rule_validation_success = bool(positive_cases) and all(
        case.get("alert_detected") for case in positive_cases
    ) and all(
        case.get("poc_executed") and not case.get("alert_detected") for case in negative_cases
    )

    failure_reason = ""
    if timed_out:
        failure_reason = "timeout"
    elif proc and proc.returncode != 0 and "PocUnsupported" in (proc.stderr or ""):
        failure_reason = "poc_unsupported"
    elif proc and proc.returncode != 0:
        failure_reason = summarize_failure_reason(proc.stderr or "")
        if not failure_reason:
            failure_reason = "process failed"
    elif positive_cases:
        failed_positive = next((case for case in positive_cases if not (case.get("poc_executed") and case.get("alert_detected"))), None)
        if failed_positive:
            failure_reason = failed_positive.get("failure_reason") or failed_positive.get("alert_log_excerpt") or "positive validation failed"
    if not failure_reason and negative_cases:
        failed_negative = next((case for case in negative_cases if case.get("alert_detected") or not case.get("poc_executed")), None)
        if failed_negative:
            failure_reason = failed_negative.get("failure_reason") or failed_negative.get("alert_log_excerpt") or "negative validation failed"
    if not failure_reason and rule_compile_result and not rule_compile_success:
        failure_reason = rule_compile_result.get("stderr") or rule_compile_result.get("stdout") or "rule compile failed"

    return {
        "cve_id": cve,
        "process_success": proc.returncode == 0 if proc else None,
        "timed_out": timed_out,
        "returncode": proc.returncode if proc else None,
        "workflow_summary_found": summary is not None,
        "elapsed_seconds": None,  # log first-to-last timestamp span; set by the batch main loop
        "iterations": (summary or {}).get("iterations"),
        "poc_lookup_success": poc_lookup_success,
        "poc_validation_success": poc_validation_success,
        "negative_generation_success": negative_generation_success,
        "negative_validation_success": negative_validation_success,
        "rule_generation_success": rule_generation_success,
        "rule_compile_success": rule_compile_success,
        "rule_validation_success": rule_validation_success,
        "failure_reason": failure_reason,
    }

def write_aggregate_outputs(run_dir: Path, all_status: list[dict[str, Any]], all_rules: dict[str, str]) -> None:
    write_text(run_dir / "status.json", json.dumps(all_status, ensure_ascii=False, indent=2))

    rules_text = "\n\n".join(
        f"# {cve}\n{rewrite_rule_sid(rule, cve)}"
        for cve, rule in all_rules.items()
        if rule.strip()
    )
    write_text(run_dir / "rules.rules", rules_text + ("\n" if rules_text else ""))


def read_json_file(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None


def collect_existing_outputs(run_dir: Path) -> None:
    all_status: list[dict[str, Any]] = []
    all_rules: dict[str, str] = {}

    for cve_dir in sorted(path for path in run_dir.iterdir() if path.is_dir()):
        cve = cve_dir.name
        summary = read_json_file(cve_dir / "workflow_summary.json")
        status = read_json_file(cve_dir / "status.json")
        if not isinstance(status, dict):
            status = analyze_summary(cve, summary)
        if status and status["rule_compile_success"]:
            rule_text = (cve_dir / "generated.rules").read_text(encoding="utf-8", errors="replace") if (cve_dir / "generated.rules").exists() else extract_rule_text(summary)
            all_rules[cve] = rule_text.strip()
        all_status.append(status)

    write_aggregate_outputs(run_dir, all_status, all_rules)


def main() -> None:
    args = parse_args()
    if args.collect_only:
        collect_dir = Path(args.collect_dir or args.output_dir).resolve()
        collect_existing_outputs(collect_dir)
        print(f"[batch] collected existing outputs: {collect_dir}")
        return

    cves = load_cves(args)
    output_dir = Path(args.output_dir).resolve()
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = output_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    all_status: list[dict[str, Any]] = []
    all_rules: dict[str, str] = {}

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    for cve in cves:
        cve_dir = run_dir / cve
        cve_dir.mkdir(parents=True, exist_ok=True)

        if args.skip_missing_cves and prebuilt_poc_paths(cve, args) and not cve_supported_by_cvelist(cve, args):
            print(f"[batch] skip {cve}: absent or rejected in cvelistV5", flush=True)
            skipped_status = {
                "cve_id": cve,
                "process_success": None,
                "timed_out": False,
                "returncode": None,
                "workflow_summary_found": False,
                "elapsed_seconds": 0,
                "skipped": True,
                "skip_reason": "absent or rejected in cvelistV5",
                "failure_reason": "absent or rejected in cvelistV5",
            }
            write_text(cve_dir / "status.json", json.dumps(skipped_status, ensure_ascii=False, indent=2))
            all_status.append(skipped_status)
            continue

        print(f"[batch] running {cve}", flush=True)
        clear_log_for_cve(cve)

        proc, timed_out, log_file = run_poc2rule(cve, args)

        if log_file.exists():
            shutil.copy2(log_file, cve_dir / log_file.name)

        summary = latest_summary_for_cve(log_file, cve)
        write_text(cve_dir / "workflow_summary.json", json.dumps(summary, ensure_ascii=False, indent=2))

        collected_pocs = collect_pocs(cve_dir)
        write_text(cve_dir / "pocs.json", json.dumps(collected_pocs, ensure_ascii=False, indent=2))

        rule_text = extract_rule_text(summary)
        write_text(cve_dir / "generated.rules", rule_text + ("\n" if rule_text else ""))

        status = analyze_summary(cve, summary, proc, timed_out)
        status["goby_pocs_used"] = [str(path.name) for path in prebuilt_poc_paths(cve, args)]
        status["elapsed_seconds"] = elapsed_seconds_from_log(log_file)
        write_text(cve_dir / "status.json", json.dumps(status, ensure_ascii=False, indent=2))
        all_status.append(status)
        all_rules[cve] = rule_text

        print(
            f"[batch] {cve}: process={status['process_success']} "
            f"poc={status['poc_lookup_success'] and status['poc_validation_success']} "
            f"negative={status['negative_generation_success'] and status['negative_validation_success']} "
            f"rule={status['rule_generation_success'] and status['rule_compile_success'] and status['rule_validation_success']}",
            flush=True,
        )

    write_aggregate_outputs(run_dir, all_status, all_rules)
    print(f"[batch] output: {run_dir}")


if __name__ == "__main__":
    main()
