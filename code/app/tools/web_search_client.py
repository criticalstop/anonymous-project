from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import requests

from app.config import settings
from app.logging_utils import log_stage


def _classify_source(url: str) -> str:
    host = urlparse(url).netloc.lower()
    if "nvd.nist.gov" in host:
        return "nvd"
    if "cve.org" in host or "cve.mitre.org" in host:
        return "cve"
    return "other"


def _extract_items(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in ("results", "data", "items", "organic", "webPages"):
        value = payload.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, dict) and isinstance(value.get("value"), list):
            return value["value"]
        if isinstance(value, dict) and isinstance(value.get("results"), list):
            return value["results"]
    return []


def _normalize_result(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    url = str(item.get("url") or item.get("link") or item.get("href") or "").strip()
    title = str(item.get("title") or item.get("name") or "").strip()
    snippet = str(item.get("snippet") or item.get("description") or item.get("content") or item.get("body") or "").strip()
    if not url and not title and not snippet:
        return None
    return {
        "title": title,
        "url": url,
        "snippet": snippet,
        "source": item.get("source") or _classify_source(url),
        "engine": item.get("engine", ""),
    }


def _request(method: str, url: str, **kwargs) -> requests.Response:
    session = requests.Session()
    session.trust_env = False
    return session.request(method, url, **kwargs)


def _unwrap_data(payload: Any) -> Any:
    if isinstance(payload, dict) and payload.get("status") == "ok" and "data" in payload:
        return payload["data"]
    return payload


def search_openwebsearch(query: str, limit: int | None = None, engines: list[str] | None = None) -> tuple[list[dict[str, Any]], str]:
    endpoint = f"{settings.web_search_url.rstrip('/')}/search"
    body: dict[str, Any] = {"query": query, "limit": limit or settings.openwebsearch_search_limit}
    selected_engines = engines if engines is not None else settings.openwebsearch_engines
    if selected_engines:
        body["engines"] = selected_engines
    try:
        response = _request("POST", endpoint, json=body, timeout=settings.web_search_timeout)
        if response.status_code >= 400:
            error = f"{endpoint} returned HTTP {response.status_code}"
            log_stage("openwebsearch_search", "error", body, error=error)
            return [], error
        payload = response.json()
        data = _unwrap_data(payload)
        results = []
        for item in _extract_items(data):
            normalized = _normalize_result(item)
            if normalized:
                normalized["query"] = query
                results.append(normalized)
        log_stage("openwebsearch_search", "ok", body, {"count": len(results)})
        return results, ""
    except Exception as exc:
        error = str(exc)
        log_stage("openwebsearch_search", "error", body, error=error)
        return [], error


def fetch_web_content(url: str, max_chars: int | None = None) -> tuple[dict[str, Any] | None, str]:
    endpoint = f"{settings.web_search_url.rstrip('/')}/fetch-web"
    body = {"url": url, "maxChars": max_chars or settings.openwebsearch_fetch_max_chars}
    try:
        response = _request("POST", endpoint, json=body, timeout=settings.web_search_timeout)
        if response.status_code >= 400:
            error = f"{endpoint} returned HTTP {response.status_code}"
            log_stage("openwebsearch_fetch", "error", body, error=error)
            return None, error
        payload = response.json()
        data = _unwrap_data(payload)
        if not isinstance(data, dict):
            error = "fetch response data is not an object"
            log_stage("openwebsearch_fetch", "error", body, error=error)
            return None, error
        data.setdefault("url", url)
        log_stage("openwebsearch_fetch", "ok", {"url": url}, {"content_length": len(str(data.get("content", "")))})
        return data, ""
    except Exception as exc:
        error = str(exc)
        log_stage("openwebsearch_fetch", "error", body, error=error)
        return None, error


def search_web(query: str, limit: int = 10) -> tuple[list[dict[str, Any]], str]:
    base_url = settings.web_search_url.rstrip("/")
    endpoints = [
        f"{base_url}/api/search",
        f"{base_url}/search",
        f"{base_url}/api?q={query}",
    ]
    last_error = ""
    for endpoint in endpoints:
        try:
            if endpoint.endswith("/search"):
                response = requests.post(endpoint, json={"query": query, "limit": limit}, timeout=settings.web_search_timeout)
            elif "?" in endpoint:
                response = _request("GET", endpoint, timeout=settings.web_search_timeout)
            else:
                response = _request("GET", endpoint, params={"q": query}, timeout=settings.web_search_timeout)
            if response.status_code >= 400:
                last_error = f"{endpoint} returned HTTP {response.status_code}"
                continue
            payload = response.json()
            results = []
            for item in _extract_items(_unwrap_data(payload)):
                normalized = _normalize_result(item)
                if normalized:
                    results.append(normalized)
                if len(results) >= limit:
                    break
            log_stage("web_search", "ok", {"query": query, "endpoint": endpoint}, {"count": len(results)})
            return results, ""
        except Exception as exc:
            last_error = f"{endpoint}: {exc}"
            continue
    log_stage("web_search", "error", {"query": query}, error=last_error)
    return [], last_error


def search_vulnerability_references(cve_id: str) -> tuple[list[dict[str, Any]], list[str]]:
    queries = [
        f"{cve_id} site:nvd.nist.gov",
        f"{cve_id} site:cve.org",
        f"{cve_id} advisory exploit",
    ]
    seen_urls: set[str] = set()
    combined: list[dict[str, Any]] = []
    errors: list[str] = []
    for query in queries:
        results, error = search_web(query)
        if error:
            errors.append(error)
        for result in results:
            url = result.get("url", "")
            dedupe_key = url or f"{result.get('title', '')}:{result.get('snippet', '')}"
            if dedupe_key in seen_urls:
                continue
            seen_urls.add(dedupe_key)
            result["query"] = query
            combined.append(result)
    return combined, errors
