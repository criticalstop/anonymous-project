from __future__ import annotations

import json
import logging
import subprocess
import traceback
from pathlib import Path

from pydantic import ValidationError
from pydantic_ai import Agent
from pydantic_ai.models import ModelSettings

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import log_stage, build_tool_logging_hooks
from app.models import VulnerabilityDocumentAnalysis, VulnDocParserInput

logger = logging.getLogger("poc2rule")


# ---------------------------------------------------------------------------
# function tools for local filesystem inspection
# ---------------------------------------------------------------------------

def tree(path: str) -> dict:
    """List files under a directory (recursive, depth-first up to 200 entries)."""
    target = Path(path).expanduser()
    if not target.is_absolute():
        target = Path.cwd() / target
    if not target.exists():
        return {"path": str(target), "error": "does not exist"}
    if not target.is_dir():
        return {"path": str(target), "error": "not a directory"}
    entries = []
    try:
        for child in sorted(target.rglob("*"))[:200]:
            suffix = "/" if child.is_dir() else ""
            entries.append(str(child.relative_to(target)) + suffix)
    except Exception as exc:
        return {"path": str(target), "error": str(exc)}
    return {"path": str(target), "entries": entries}


def file(path: str) -> dict:
    """Run the system `file` command to determine the type of a file."""
    target = Path(path).expanduser()
    if not target.is_absolute():
        target = Path.cwd() / target
    result = {"path": str(target), "exists": target.exists(), "file_type": "", "error": ""}
    if not target.exists():
        result["error"] = "does not exist"
        return result
    try:
        proc = subprocess.run(["file", "-b", str(target)], text=True, capture_output=True, timeout=10)
        result["file_type"] = proc.stdout.strip() or proc.stderr.strip()
    except Exception as exc:
        result["error"] = str(exc)
    return result


def read(path: str) -> dict:
    """Read a text file and return its content (max 8000 chars)."""
    target = Path(path).expanduser()
    if not target.is_absolute():
        target = Path.cwd() / target
    result: dict = {"path": str(target), "exists": target.exists(), "content": "", "error": ""}
    if not target.exists():
        result["error"] = "does not exist"
        return result
    try:
        result["content"] = target.read_text(encoding="utf-8", errors="ignore")[:8000]
    except Exception as exc:
        result["error"] = str(exc)
    return result


PROMPT = """
You parse a human-written vulnerability document for an offline vulnerability detection and mitigation workflow.

Strict scope:
- The PoC source is not just context; use it together with the document to infer attack behavior, required service URL/port hints, and which environment details matter.
- Do not require the document to repeat request paths, headers, payloads, commands, or exploit arguments that are inferable from the PoC.
- Extract only information present in the vulnerability document or directly visible in the supplied PoC source.
- Do not invent missing product names, versions, CWE IDs, dependencies, ports, commands, or detection boundaries.
- Ignore template placeholders and empty form fields. Do not extract empty Markdown table rows, table headers without real data rows, HTML comments, section headings without user content, list items ending with ':' or '：' but no value, or labels like '访问地址：', '健康检查：', '预期响应：', '构建命令：', '启动命令：', '包名：', '版本：', '安装命令：' when no value follows.
- If the document mentions defect-code analysis or key code snippets, put them in `overview.vulnerable_code`.
- If the document mentions patch commits, PRs, fix info, or local patch JSON paths, put them in `overview.patch_info`.
- Preserve remaining root-cause, trigger-condition, or analysis text in `overview.analysis_notes`.

Local filesystem inspection:
- The `input_files` list in the user message contains paths to source code, binaries, archives, or documentation provided by the user.
- You MUST use the available tools to explore these paths before producing the final output:
  1. Use `tree` on each directory to discover its layout.
  2. Use `file` on interesting files (binaries, archives, scripts, Dockerfiles, README files, configs, etc.) to determine their type.
  3. Use `read` to read text files such as README, Makefile, CMakeLists.txt, INFO, setup.py, Cargo.toml, package.json, Dockerfile, docker-compose.yml, shell scripts, source files, etc.
- From the inspection results, infer: environment_type, install_steps, dependencies, run_command, and any other relevant fields.
- Record key findings and file paths in the appropriate output fields.

CVE-style description generation:
- MUST also populate `cve_style_description`: a single English prose paragraph in the NVD/CVE description style.
- Generic template: [VULNTYPE] in [COMPONENT] in [VENDOR] [PRODUCT] [VERSION] allows [ATTACKER] to [IMPACT] via [VECTOR].
- VENDOR: usually unknown from offline docs; skip the "[VENDOR]" slot when not stated.
- COMPONENT: omit the " in [COMPONENT]" sub-clause when not stated.
- PRODUCT: MUST be present; if the document does not name a product, infer from the title/component/summary rather than leaving the description empty.
- VERSION: use PDF phrasing — "X and earlier", "before X", "X through Y". Omit the version clause entirely when affected_versions is unknown (do NOT emit "unspecified versions").
- ATTACKER: use "attackers" (PDF default) when the attacker is unspecified.
- IMPACT: state the concrete impact from overview.summary/vulnerability_type; use "unspecified impact" only when truly unknown.
- VECTOR: state the vector from the PoC/detection_boundary.should_match; use "via unspecified vectors" only when truly unknown.
- XSS (vulnerability_type contains "xss"/"cross-site"): prefer "[PRODUCT] [VERSION] allows attackers to inject arbitrary web script or HTML via [VECTOR]."
- SQL injection (vulnerability_type contains "sql injection"/"sqli"): prefer "[PRODUCT] [VERSION] allows attackers to execute arbitrary SQL commands via [VECTOR]."
- Derive VULNTYPE from overview.vulnerability_type, falling back to the first CWE entry, then to "A vulnerability".
- Base every claim ONLY on the document, PoC source, and filesystem inspection. Do NOT invent product names, versions, or vectors.
- Output ONLY the description prose in `cve_style_description`; no JSON keys, no markdown, no field labels.

Output only a VulnerabilityDocumentAnalysis object.
""".strip()


PLACEHOLDER_VALUES = {
    "访问地址",
    "健康检查",
    "预期响应:",
    "构建命令",
    "启动命令",
    "运行端口:",
    "包名",
    "版本",
    "安装命令:",
    "仓库地址",
    "commit/tag/branch",
}


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if stripped in PLACEHOLDER_VALUES:
        return True
    if stripped.endswith(":") or stripped.endswith("："):
        return True
    compact = stripped.replace(" ", "")
    if compact and set(compact) <= {"|", "-", ":", "："}:
        return True
    if "|" in stripped and any(header in stripped for header in ("名称", "版本", "包管理器", "安装命令", "文件", "函数/类", "说明")):
        return True
    if stripped.startswith("<!--") and stripped.endswith("-->"):
        return True
    return False


def _clean_list(values: list[str]) -> list[str]:
    cleaned = []
    seen = set()
    for value in values:
        item = str(value).strip()
        if _is_placeholder(item) or item in seen:
            continue
        seen.add(item)
        cleaned.append(item)
    return cleaned


def _clean_text(value: str) -> str:
    text = str(value).strip()
    return "" if _is_placeholder(text) else text




def clean_document_analysis(analysis: VulnerabilityDocumentAnalysis) -> VulnerabilityDocumentAnalysis:
    analysis.title = _clean_text(analysis.title)
    analysis.product = _clean_text(analysis.product)
    analysis.component = _clean_text(analysis.component)
    analysis.overview.summary = _clean_text(analysis.overview.summary)
    analysis.overview.vulnerability_type = _clean_text(analysis.overview.vulnerability_type)
    analysis.overview.affected_versions = _clean_list(analysis.overview.affected_versions)
    analysis.overview.cwe = _clean_list(analysis.overview.cwe)
    analysis.overview.vulnerable_code = _clean_list(analysis.overview.vulnerable_code)
    analysis.overview.patch_info = _clean_list(analysis.overview.patch_info)
    analysis.overview.analysis_notes = _clean_list(analysis.overview.analysis_notes)
    analysis.environment_setup.environment_type = _clean_text(analysis.environment_setup.environment_type)
    analysis.environment_setup.recommended_run_method = _clean_text(analysis.environment_setup.recommended_run_method)
    analysis.environment_setup.install_steps = _clean_list(analysis.environment_setup.install_steps)
    analysis.environment_setup.dependencies = _clean_list(analysis.environment_setup.dependencies)
    analysis.environment_setup.required_config = _clean_list(analysis.environment_setup.required_config)
    analysis.environment_setup.run_command = _clean_text(analysis.environment_setup.run_command)
    analysis.environment_setup.service_endpoints = [item for item in analysis.environment_setup.service_endpoints if not (_is_placeholder(item.url) and _is_placeholder(item.port))]
    analysis.environment_expectation.ports = _clean_list(analysis.environment_expectation.ports)
    analysis.environment_expectation.startup_checks = _clean_list(analysis.environment_expectation.startup_checks)
    analysis.environment_expectation.expected_responses = _clean_list(analysis.environment_expectation.expected_responses)
    analysis.environment_expectation.interaction_notes = _clean_list(analysis.environment_expectation.interaction_notes)
    analysis.detection_boundary.should_match = _clean_list(analysis.detection_boundary.should_match)
    analysis.detection_boundary.should_not_match = _clean_list(analysis.detection_boundary.should_not_match)
    analysis.detection_boundary.scan_like_negative_behaviors = _clean_list(analysis.detection_boundary.scan_like_negative_behaviors)
    analysis.detection_boundary.normal_negative_behaviors = _clean_list(analysis.detection_boundary.normal_negative_behaviors)
    analysis.cve_style_description = _clean_text(analysis.cve_style_description)
    return analysis


def _coerce_doc_parser_output(output: str):
    try:
        return (VulnerabilityDocumentAnalysis.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("vuln_doc_parser: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_vuln_doc_parser(raw: str) -> VulnerabilityDocumentAnalysis:
    return VulnerabilityDocumentAnalysis()


async def parse_vulnerability_document(payload: VulnDocParserInput) -> VulnerabilityDocumentAnalysis:
    log_stage(
        "agent_vuln_doc_parser_input",
        "ok",
        {
            "doc_chars": len(payload.doc_text),
            "poc_chars": len(payload.poc_source),
            "vuln_id_hint": payload.vuln_id_hint,
            "input_files": payload.input_files,
        },
    )
    agent = Agent(
        build_llm_model(),
        output_type=local_output_type(VulnerabilityDocumentAnalysis),
        system_prompt=PROMPT,
        model_settings=ModelSettings(temperature=0.1, timeout=settings.llm_timeout),
        tools=[tree, file, read],
        capabilities=[build_tool_logging_hooks("vuln_doc_parser")],
        retries=3
    )
    input_files_list = "\n".join(f"  - {fp}" for fp in payload.input_files) if payload.input_files else "  (none)"
    output = await run_output_checked(
        agent,
        f"""
        Vulnerability ID hint: {payload.vuln_id_hint or 'none'}

        Vulnerability document:
        {payload.doc_text}

        PoC source:
        {payload.poc_source}

        input_files:
        {input_files_list}
        """.strip(),
        agent_name="vuln_doc_parser",
        coerce=_coerce_doc_parser_output,
        fallback=_failed_vuln_doc_parser,
    )
    output = clean_document_analysis(output)
    log_stage("agent_vuln_doc_parser_output", "ok", output_data=output.model_dump())
    return output
