from __future__ import annotations

import json
import logging
import os
import re
import traceback
from pathlib import Path
from typing import Any, Literal

import requests
from pydantic import BaseModel, Field, ValidationError
from pydantic_ai import Agent, RunContext
from pydantic_ai.models import ModelSettings

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked, run_with_retry
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import log_stage
from app.models import CVESummary, VulnerabilityEvidence
from app.paths import resolve_cvelist_paths
from app.tools.cve_search import CVEParser

logger = logging.getLogger("poc2rule")
EVIDENCE_LABELS = ("github_patch_diff", "public_poc", "source_analysis", "affected_versions", "cwe")
RAW_CONTENT_LABELS = ("public_poc", "source_analysis", "affected_versions", "cwe")


class EvidenceCollectorInput(BaseModel):
    cve_id: str
    summary: CVESummary | None = None
    references: list[dict[str, Any]] = Field(default_factory=list)
    affected_versions: list[dict[str, Any]] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)


class PageEvidence(BaseModel):
    url: str
    evidence: dict[str, list[str]] = Field(default_factory=lambda: {label: [] for label in EVIDENCE_LABELS})
    evidence_urls: dict[str, list[str]] = Field(default_factory=lambda: {label: [] for label in EVIDENCE_LABELS})


PARENT_PROMPT = """
You are a vulnerability evidence search coordinator and validator.

Do not return explanatory prose. Return only a VulnerabilityEvidence object.
For every evidence value, fill VulnerabilityEvidence.evidence_urls[label] with the source URL that produced it.
Do not include generic summaries. Store only directly useful raw artifacts or disk paths.

Use the `search_evidence` tool with different targeted keywords for each evidence type:
- github_patch_diff:
  - "<CVE> github commit patch diff"
  - "<CVE> fix commit pull request"
  - "<CVE> vendor patch commit"
- public_poc:
  - "<CVE> PoC exploit github"
  - "<CVE> exploit-db"
  - "<CVE> raw exploit"
- source_analysis:
  - "<CVE> root cause analysis"
  - "<CVE> vulnerable function source code"
  - "<CVE> affected source analysis"
- affected_versions: search only if knowledge base says affected versions are missing.
- cwe: search only if knowledge base says CWE is missing.

For every search result, judge usefulness only from title, description/snippet, and URL.
Then:
- For GitHub commit URLs, call `download_github_commit_diff` first. It writes structured diff JSON to disk. Add only the JSON file path to `github_patch_diff`.
- For public PoC URLs, call `fetch_and_extract_url`; treat the returned PageEvidence as candidate evidence, not automatically trusted.
- For source analysis URLs, call `fetch_and_extract_url`; treat the returned PageEvidence as candidate evidence, not automatically trusted.
- For affected_versions and cwe, call `fetch_and_extract_url` only when Elasticsearch is missing that information.

After every tool call, validate candidate evidence before copying it into final VulnerabilityEvidence:
- Keep only evidence that clearly belongs to the target CVE or to the same product/component/vulnerability described by the Elasticsearch summary.
- Drop evidence for unrelated products, unrelated CVEs, unrelated versions, or generic exploit/security discussion.
- Drop PoC items unless they are raw code, raw HTTP, payloads, or concrete commands for this vulnerability.
- Drop source_analysis items unless they mention concrete vulnerable source files, functions, code paths, root cause, or trigger behavior relevant to this vulnerability.
- Drop affected_versions/CWE if Elasticsearch already has that information.
- Drop explanatory text and relevance reasons.

Output policy:
- No explanatory text in evidence values.
- Treat fetch_and_extract_url output as candidate evidence only; validate it against this CVE and knowledge base summary before final output.
- Exclude evidence for unrelated products, unrelated CVEs, unrelated versions, or generic vulnerability content.
- PoC values must be raw PoC/code/request/payload content.
- GitHub patch diff values must be structured diff JSON file paths created by download_github_commit_diff.
- Search affected_versions only if has_affected_versions is false.
- Search cwe only if has_cwe is false.

Do not call fetchWebContent directly; the child agent inside `fetch_and_extract_url` must call it.
Fetch at most the configured maximum number of URLs total.
Deduplicate values.
""".strip()


CHILD_PROMPT = """
You are a raw webpage candidate artifact extractor.

You must use OpenWebSearch MCP `fetchWebContent` to read the given URL before extracting anything.
You can see only one URL and candidate labels. You must not decide final relevance across the whole CVE; the parent agent will validate your candidates.
Do not return explanations, relevance reasons, summaries, or prose like "this page contains".
For every non-empty candidate evidence item, also fill PageEvidence.evidence_urls[label] with the source URL.
Return only raw useful artifacts in PageEvidence.evidence:
- public_poc: exact raw PoC code, exploit script, raw HTTP request, payload, or command content. Prefer complete code blocks. Do not summarize PoCs.
- source_analysis: source-level root-cause snippets, vulnerable function/file names with the exact surrounding technical analysis text from the page.
- affected_versions: exact affected version ranges only.
- cwe: exact CWE IDs/names only.
- github_patch_diff: leave empty; GitHub commit diff must be handled by download_github_commit_diff.

If the page lacks clear useful content for requested labels, return empty lists.
Every non-empty item should be copied or minimally trimmed from page content. No explanatory text.
""".strip()


def _ensure_local_mcp_bypasses_proxy() -> None:
    no_proxy_hosts = ["127.0.0.1", "localhost", "web-search"]
    for key in ("NO_PROXY", "no_proxy"):
        current = os.getenv(key, "")
        values = [value.strip() for value in current.split(",") if value.strip()]
        for host in no_proxy_hosts:
            if host not in values:
                values.append(host)
        os.environ[key] = ",".join(values)


def _build_mcp_toolset():
    # Keep the MCP extra out of ordinary CVE workflows. The module import is
    # intentionally lazy so app.main remains usable when MCP is unavailable.
    from pydantic_ai.mcp import MCPToolset

    _ensure_local_mcp_bypasses_proxy()
    return MCPToolset(
        settings.openwebsearch_mcp_url,
        init_timeout=settings.web_search_timeout,
        read_timeout=max(settings.web_search_timeout * 3, 60),
        max_retries=3,
    )


def _build_search_agent() -> Agent:
    return Agent(
        build_llm_model(),
        output_type=str,
        system_prompt="Use the OpenWebSearch MCP search tool. Return the raw search result JSON/text only.",
        toolsets=[_build_mcp_toolset()],
        model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
        retries=3
    )


def _build_child_agent() -> Agent:
    return Agent(
        build_llm_model(),
        output_type=local_output_type(PageEvidence),
        system_prompt=CHILD_PROMPT,
        toolsets=[_build_mcp_toolset()],
        model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
        retries=3
    )


def _github_commit_from_url(url: str) -> tuple[str, str, str] | None:
    match = re.search(r"github\.com/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})", url)
    if not match:
        return None
    return match.group(1), match.group(2).removesuffix(".git"), match.group(3)


def _request_json(url: str) -> dict[str, Any]:
    session = requests.Session()
    session.trust_env = False
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "poc2rule-vuln-evidence"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    response = session.get(url, headers=headers, timeout=settings.web_search_timeout)
    response.raise_for_status()
    return response.json()


def _write_github_commit_diff(cve_id: str, owner: str, repo: str, commit_hash: str, payload: dict[str, Any]) -> str:
    files = []
    for file_item in payload.get("files", []) or []:
        if not isinstance(file_item, dict):
            continue
        files.append({
            "filename": file_item.get("filename", ""),
            "status": file_item.get("status", ""),
            "additions": file_item.get("additions", 0),
            "deletions": file_item.get("deletions", 0),
            "changes": file_item.get("changes", 0),
            "patch": file_item.get("patch", ""),
            "raw_url": file_item.get("raw_url", ""),
            "blob_url": file_item.get("blob_url", ""),
        })
    structured = {
        "cve_id": cve_id,
        "repository": f"{owner}/{repo}",
        "commit_hash": commit_hash,
        "html_url": payload.get("html_url", ""),
        "message": ((payload.get("commit") or {}).get("message") or ""),
        "author": ((payload.get("commit") or {}).get("author") or {}),
        "files": files,
    }
    target_dir = settings.evidence_dir / cve_id / "github_commits"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{owner}_{repo}_{commit_hash}.json"
    target.write_text(json.dumps(structured, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(target)


def _build_parent_agent(cve_id: str) -> Agent:
    parent_agent = Agent(
        build_llm_model(),
        output_type=local_output_type(VulnerabilityEvidence),
        system_prompt=PARENT_PROMPT,
        model_settings=ModelSettings(temperature=0.0, timeout=settings.llm_timeout),
        retries=3
    )

    counters = {"fetches": 0}

    @parent_agent.tool_plain
    async def search_evidence(query: str) -> str:
        """Run one OpenWebSearch search query through a dedicated search agent and return raw results."""
        search_agent = _build_search_agent()
        async with search_agent:
            result = await run_with_retry(search_agent,
                agent_name="vuln_evidence_search",
                prompt=f"""
                Search query: {query}
                Limit: {settings.openwebsearch_search_limit}
                Engines: {settings.openwebsearch_engines}

                Use the MCP search tool once. Return raw result JSON/text only.
                """.strip()
            )
        return str(result.output)

    @parent_agent.tool
    async def fetch_and_extract_url(
        ctx: RunContext[None],
        url: str,
        candidate_labels: list[Literal["public_poc", "source_analysis", "affected_versions", "cwe"]],
    ) -> PageEvidence:
        """Return candidate PageEvidence for exactly one URL. The parent agent must validate relevance before final output."""
        if counters["fetches"] >= settings.openwebsearch_max_fetch_urls:
            return PageEvidence(url=url)
        counters["fetches"] += 1
        child_agent = _build_child_agent()
        async with child_agent:
            page = await run_output_checked(
                child_agent,
                f"""
                URL: {url}
                Candidate labels: {candidate_labels}
                Fetch max chars: {settings.openwebsearch_fetch_max_chars}

                You can see only this one URL. Use fetchWebContent for this URL only. Return only raw artifacts for candidate labels.
                """.strip(),
                agent_name="vuln_evidence_fetch",
                coerce=lambda out: _coerce_page_evidence(out, url),
                fallback=_failed_page_evidence,
            )
        return _normalize_page_evidence(page, url)

    @parent_agent.tool_plain
    def download_github_commit_diff(url: str) -> PageEvidence:
        """Download a GitHub commit through the GitHub commits API, structure the diff, and write it to disk."""
        if counters["fetches"] >= settings.openwebsearch_max_fetch_urls:
            return PageEvidence(url=url)
        counters["fetches"] += 1
        parsed = _github_commit_from_url(url)
        if not parsed:
            return PageEvidence(url=url)
        owner, repo, commit_hash = parsed
        api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{commit_hash}"
        payload = _request_json(api_url)
        path = _write_github_commit_diff(cve_id, owner, repo, commit_hash, payload)
        return PageEvidence(
            url=url,
            evidence={"github_patch_diff": [path]},
            evidence_urls={"github_patch_diff": [url]},
        )

    return parent_agent


def _normalize_evidence_dict(evidence: dict[str, Any]) -> dict[str, list[str]]:
    normalized: dict[str, list[str]] = {label: [] for label in EVIDENCE_LABELS}
    for label in EVIDENCE_LABELS:
        value = evidence.get(label, [])
        if isinstance(value, str):
            items = [value]
        else:
            items = [str(item) for item in value if item]
        seen = set()
        for item in items:
            if item not in seen:
                seen.add(item)
                normalized[label].append(item)
    return normalized


def _normalize_evidence_urls(urls: dict[str, Any]) -> dict[str, list[str]]:
    normalized: dict[str, list[str]] = {label: [] for label in EVIDENCE_LABELS}
    for label in EVIDENCE_LABELS:
        value = urls.get(label, [])
        if isinstance(value, str):
            items = [value]
        else:
            items = [str(item) for item in value if item]
        seen = set()
        for item in items:
            if item not in seen:
                seen.add(item)
                normalized[label].append(item)
    return normalized


def _normalize_page_evidence_urls(evidence: dict[str, list[str]], urls: dict[str, Any], url: str) -> dict[str, list[str]]:
    normalized = _normalize_evidence_urls(urls)
    for label in EVIDENCE_LABELS:
        if evidence.get(label) and not normalized[label]:
            normalized[label].append(url)
    return normalized


def _normalize_evidence(evidence: VulnerabilityEvidence, cve_id: str) -> VulnerabilityEvidence:
    evidence.cve_id = evidence.cve_id or cve_id
    evidence.evidence = _normalize_evidence_dict(evidence.evidence)
    evidence.evidence_urls = _normalize_evidence_urls(evidence.evidence_urls)
    return evidence


def _normalize_page_evidence(page: PageEvidence, url: str) -> PageEvidence:
    page.url = page.url or url
    page.evidence = _normalize_evidence_dict(page.evidence)
    page.evidence_urls = _normalize_page_evidence_urls(page.evidence, page.evidence_urls, page.url)
    return page


def _coerce_page_evidence(output: str, url: str):
    try:
        page = PageEvidence.model_validate(json.loads(output))
        return (_normalize_page_evidence(page, url), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("vuln_evidence_collector: failed to coerce page evidence:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_page_evidence(raw: str) -> PageEvidence:
    return PageEvidence(url="")


def _coerce_evidence_output(output: str, cve_id: str):
    try:
        evidence = VulnerabilityEvidence.model_validate(json.loads(output))
        return (_normalize_evidence(evidence, cve_id), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("vuln_evidence_collector: failed to coerce evidence output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_evidence(raw: str) -> VulnerabilityEvidence:
    return VulnerabilityEvidence(cve_id="")


async def collect_vulnerability_evidence(cve_id: str) -> VulnerabilityEvidence:
    base_path = Path(os.path.abspath(__file__)).parent.parent
    schema_path, cves_root = resolve_cvelist_paths(base_path)
    parser = CVEParser(schema_path, cves_root)
    search_result=parser.search_cve(cve_id)
    payload = EvidenceCollectorInput(
        cve_id=cve_id,
        summary=search_result["description"],
        references=search_result["references"],
        affected_versions=search_result["affected_products"],
        cwe=[problem["description"] for problem in search_result["problem_types"]]
    )

    log_stage("agent_vuln_evidence_parent_input", "ok", payload.model_dump())
    agent = _build_parent_agent(cve_id)
    async with agent:
        evidence = await run_output_checked(
            agent,
            f"""
            CVE: {payload.cve_id}
            CVE description:
            {payload.summary}

            Search limits:
            - engines: {settings.openwebsearch_engines}
            - search result limit per query: {settings.openwebsearch_search_limit}
            - fetch max chars: {settings.openwebsearch_fetch_max_chars}
            - maximum URLs to fetch: {settings.openwebsearch_max_fetch_urls}

            knowledge base flags:
            - has_affected_versions: {bool(payload.affected_versions)}
            - has_cwe: {bool(payload.cwe)}

            cve references:
            {json.dumps(payload.references, ensure_ascii=False, indent=2)}
            """.strip(),
            agent_name="vuln_evidence_parent",
            coerce=lambda out: _coerce_evidence_output(out, cve_id),
            fallback=_failed_evidence,
        )
    evidence.cve_id = evidence.cve_id or cve_id
    log_stage("agent_vuln_evidence_urls", "ok", {"cve_id": cve_id}, evidence.evidence_urls,compact=False)
    log_stage("agent_vuln_evidence_parent_output", "ok", evidence.model_dump(mode="json"),compact=False)
    return evidence
