from __future__ import annotations
import json
import logging
from pydantic import BaseModel, ValidationError
from pydantic_ai import Agent
from pydantic_ai.models import ModelSettings

from app.agent_utils import _classify_validation_error, local_output_type, run_output_checked
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import log_stage
from app.models import (
    ExploitCandidate,
    PocGenerationResult,
    VulnerabilityDocumentAnalysis,
)

logger = logging.getLogger("poc2rule")


def _coerce_poc_gen_output(output: str):
    try:
        return (PocGenerationResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        logger.warning("poc_generator: failed to coerce output: %s", output[:200])
        return (None, "parse")


def _failed_poc_gen(raw: str) -> PocGenerationResult:
    return PocGenerationResult(
        should_continue=False,
        reason=f"unstructured output from model: {raw[:200]}",
        contains_core_logic=False,
        detected_format="unsupported",
        generated_python_poc="",
    )

class PocGeneratorInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    exploit: ExploitCandidate
    poc_source: str
    victim_base_url: str = ""
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None

PROMPT = """
You are an expert Security Detection Engineer. Your objective is to analyze vulnerability documentation or proof-of-concept code (which may be written in any language, pseudocode, or raw network traces) and generate a POSITIVE PoC: a Python traffic script whose requests TRIGGER the vulnerability. This is strictly for defensive purposes: to reproduce the attack signature in an authorized, air-gapped lab environment so we can build and validate SIEM/IDS detection rules.

# Trigger-verification value (PRIMARY PRINCIPLE)

The generated script must faithfully reproduce the requests that TRIGGER the vulnerability — the trigger payload and its conditions (traversal sequences, injection operators, deserialization gadgets, auth-bypass tokens, SSRF targets, template expressions, etc.) MUST be preserved verbatim. Do NOT de-weaponize, do NOT strip the trigger, and do NOT produce benign near-miss traffic.

You may ONLY strip side effects that are UNRELATED to the vulnerability trigger: shellcode execution and dropped binaries, persistence mechanisms, data exfiltration to attacker-controlled hosts, destructive file operations, and post-exploitation cleanup. Everything the request needs to hit the vulnerable sink must remain.

Your task:
1. Analyze the provided vulnerability material (snippets, pseudo-code, or code in Python, Go, PHP, Ruby, curl commands, etc.). Determine whether it contains concrete network traffic signatures required to reproduce the vulnerability trigger (e.g., specific HTTP headers, URI paths and payloads, FTP commands, SMB messages, or any protocol-level exchange).
2. If the provided text does not contain enough concrete traffic patterns to reconstruct a valid triggering test case, return `should_continue=false` and explain why.
3. If the text contains clear request patterns (e.g., HTTP request snippets, curl-like commands, raw requests, pseudocode, or code that constructs network packets), convert it into a minimal Python traffic-generation script that reproduces the triggering request sequence against the victim service.

# Requirements for the generated Python script

- It must be a complete, headless Python script. It may perform multi-step interaction (e.g. login → fetch token → trigger the exploit) when the original traffic sequence requires it; simply reproduce the original request order faithfully.
- TARGET: all network requests MUST be directed to the victim service base URL supplied in the user prompt (`Victim service base URL`). Preserve the original URI paths, query strings, and protocol-specific commands/messages exactly; only the host/port changes to the victim's. If the user prompt does not supply a base URL, default to http://victim:8000.
- PROTOCOL: be protocol-neutral. HTTP, FTP, SMB, or any other PLAINTEXT protocol shown in the source may be reproduced with its standard client library. Encrypted (TLS/SSL) traffic cannot be inspected by our capture mechanism; if the trigger can ONLY be reproduced over an encrypted channel with no plaintext-equivalent path, return `should_continue=false` and say so.
- Libraries: only `requests`, `ftplib`, `pysmb`, or their equivalents for the protocol at hand are permitted for network communication. Do not use any other external networking libraries unless explicitly allowed.
- Remove all traces of: product names, vendor branding, author metadata, comments containing public URLs or C2 addresses, and any references to actual public IP addresses or domains. Replace all target hosts with the victim base URL's host.
- Do NOT include weaponized side effects: no shellcode execution, no persistence, no data exfiltration, no destructive actions. The exploit TRIGGER (the request payload itself) is kept; the weaponized aftermath is not.

Output rules:
- `detected_format` indicates how the input provided the traffic signature. It must be one of: python, http_request, pseudocode, unsupported. (Treat code in other languages as pseudocode for analysis.)
- `contains_core_logic` must be true if and only if the essential triggering traffic signatures (the minimal set of protocol fields necessary to hit the vulnerable sink) are present and can be safely extracted.
- `should_continue` must be false if `contains_core_logic` is false.
- `generated_python_poc` must contain the complete Python script when `should_continue` is true; it must be an empty string when `should_continue` is false.
""".strip()

agent = Agent(
    build_llm_model(),
    output_type=local_output_type(PocGenerationResult),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.2, timeout=settings.llm_timeout),
    retries=3
)


async def generate_poc(payload: PocGeneratorInput) -> PocGenerationResult:
    log_stage("agent_poc_generator_input", "ok", payload.model_dump())
    PROMPT_STR = f"""
    CVE: {payload.cve_id}
    {payload.cve_description}

    Victim service base URL (target all requests here): {payload.victim_base_url or 'http://victim:8000'}

    PoC source:
    {payload.poc_source}

    Structured vulnerability document:
    {payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}
    """.strip()
    output = await run_output_checked(
        agent,
        PROMPT_STR,
        agent_name="poc_generator",
        coerce=_coerce_poc_gen_output,
        fallback=_failed_poc_gen,
    )
    log_stage("agent_poc_generator_output", "ok", None, output.model_dump())
    return output
