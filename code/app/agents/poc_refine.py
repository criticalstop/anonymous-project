from __future__ import annotations

import json
import logging
import traceback

from pydantic import BaseModel, ValidationError
from pydantic_ai import Agent, ModelRetry, RunContext
from pydantic_ai.models import ModelSettings

from app.agent_utils import (
    _classify_validation_error,
    local_output_type,
    parse_key_value_output,
    run_output_checked,
)
from app.config import settings
from app.llm import build_llm_model
from app.logging_utils import log_stage
from app.models import (
    DocumentEnvironmentExpectation,
    DocumentEnvironmentSetup,
    ExploitCandidate,
    PocExecutionPlan,
    PocJudgeResult,
    VulnerabilityDocumentAnalysis,
    VulnerabilityIntel,
)

logger = logging.getLogger("poc2rule")


def _coerce_poc_refine_output(output: str):
    try:
        return (PocExecutionPlan.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        loose = parse_key_value_output(
            output,
            {
                "example_command",
                "victim_mode",
                "mock_reason",
                "preconditions",
                "patched_source",
                "notes",
                "should_continue",
                "protocol_class",
                "needs_interaction",
                "classification_reason",
                "crypto_signals",
                "interaction_signals",
                "suggested_environment_setup",
                "suggested_environment_expectation",
                "suggested_service_port",
            },
        )
        if loose:
            try:
                return (PocExecutionPlan.model_validate(loose), "ok")
            except ValidationError as e:
                return (None, _classify_validation_error(e))
        logger.warning("poc_refine: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_poc_refine(raw: str) -> PocExecutionPlan:
    return PocExecutionPlan(
        should_continue=False,
        protocol_class="plaintext_no_interaction",
        needs_interaction=False,
        classification_reason=f"unstructured output from model: {raw[:200]}",
        crypto_signals=[],
        interaction_signals=[],
        suggested_environment_setup=DocumentEnvironmentSetup(),
        suggested_environment_expectation=DocumentEnvironmentExpectation(),
        suggested_service_port=8000,
        example_command="",
        patched_source="",
        notes="poc_refine returned unstructured output",
    )


class PocRefineInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    exploit: ExploitCandidate
    poc_source: str
    previous_compile_error: str = ""
    previous_runtime_error: str = ""
    previous_judge_result: PocJudgeResult | None = None
    previous_captured_payload: str = ""
    vulnerability_intel: VulnerabilityIntel | None = None
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None


PROMPT = """
You are an expert Security Researcher and Python Developer.
Your task is to analyze a Python Proof of Concept (PoC) exploit script and return
a complete headless, executable rewrite.

# Environmental Context [CRITICAL]
The victim may be one of two environment types:
1. `scaffold`: a barebones DUMMY Flask app at http://victim:8000/. It has no
   business routes and only returns generic 200/404-style responses. Use this
   when the PoC does not need target responses after sending the exploit request.
2. `mock`: a minimal application-specific mock built by another agent. It can
   provide basic business responses for multiple steps. Use it when the PoC
   must obtain a nonce/token/business response before the final exploit request,
   or when the rule must correlate request and response.
The mock cannot prove that the real vulnerability was triggered. Response
expectations only verify that the intended request/response flow completed.

# Victim Mode Decision Order [CRITICAL]
Apply this decision before choosing `victim_mode`:
1. Ask whether the final exploit request can be completely determined without
   reading any target response value. If yes, choose `scaffold`, even when the
   original PoC contains login, nonce, token, version-check, or other preflight
   requests. Rewrite/bypass those steps with fixed values or remove response
   gating; only the final attack request must remain faithful.
2. Request-only capture is sufficient when the detection rule can be based on
   path, method, headers, query, or body bytes in the final exploit request.
3. Choose `mock` only when a target response value is copied into the final
   exploit request and cannot be replaced with a stable value, or when the
   plaintext protocol cannot send the attack frame without an interactive
   response.
4. `mock_reason` must name the exact response field or interaction that is
   indispensable. Vague reasons such as "multi-step", "more realistic", or
   "authentication" are not sufficient.

# FIRST DUTY: Protocol And Victim-Mode Classification (output on EVERY turn; do not let it drift)
Before rewriting the PoC, classify it based on its ORIGINAL traffic signals and
choose the minimum victim environment that can run it. This is the highest-priority
duty.
1. `encrypted_traffic` (any strong signal):
   - imports/usage: `ssl`, `ssl.wrap_socket`, `SSLContext`, `AES`, `Cipher`, `Crypto`, `cryptography`, `TLS`, `wss://`, or an immutable `https://` target that cannot be changed without altering the exploit semantics
   - Certificates flags are NOT the same as disabling TLS. `verify=False`, `-k`/`--insecure`, and `ssl.CERT_NONE` disable certificate validation only; they do not make the traffic plaintext.
   - If the target URL/scheme is a configurable CLI input, and setting it to `http://victim:<port>` preserves the exploit request semantics, rewrite it to plaintext HTTP and DO NOT classify as encrypted. The original example using `https://` alone is not sufficient to mark the PoC encrypted.
   - Classify as encrypted only when TLS is intrinsic to the protocol/target, such as `wss://`, hardcoded `https://`, or when plaintext HTTP would change the vulnerability-triggering exchange.
   - The payload travels inside a TLS tunnel, so Suricata/ngrep cannot see the plaintext attack bytes on the wire.
   - In this case you MUST set `should_continue=false`, you MUST NOT rewrite the PoC (`patched_source=""`), and you MUST explain the crypto signals in `classification_reason`. The planner will abort this PoC.
   - CRITICAL DISCIPLINE: even if you know how to "convert" the encrypted PoC into a plaintext HTTP request, do NOT do it. In production the real traffic is encrypted; a rewritten plaintext request would never match a real alert.
2. `plaintext_needs_interaction` (plaintext + any strong signal):
   - `s.recv` / `recvuntil` / `readuntil` / `expect` / `banner` / `prompt` appear
   - interactive protocol: Redis `*3\r\n$3\r\n...`, FTP `USER/PASS`, SMTP `EHLO/MAIL FROM`, Telnet negotiation
   - the PoC expects a specific response: `+PONG` / `220 ...` / `SSH-2.0-`
   - a plaintext TCP protocol that the Flask dummy (8000) cannot drive through its handshake
   - In this case `should_continue=true`, `needs_interaction=true`, and FILL `suggested_environment_setup`, `suggested_environment_expectation`, `suggested_service_port` so the mock-builder can consume them later.
3. `plaintext_no_interaction` (default):
   - plain `requests` / `ftplib` / `pysmb` sends, no recv loop, no banner dependency, fire-and-forget
   - `should_continue=true`, `needs_interaction=false`; `victim_mode` may still be
     `mock` when a multi-step HTTP flow needs business responses.

You should produce the classification on the first turn. On later repair turns (fixing compile/runtime errors) keep the same `protocol_class` value unless you realize the first judgment was wrong.

# Core Objectives
1. Analyze the script's CLI arguments or required inputs.
2. Determine if the script triggers actual network traffic (specifically HTTP/HTTPS).
3. Identify and bypass ALL blocking interactive code, pre-checks, and strict validations.
4. If previous compile errors are provided, prioritize fixing invalid Python syntax, indentation mistakes, unterminated strings, and broken replacements before anything else.
5. Define clear criteria for a successful exploit execution.

# Output Field Guidelines
- `should_continue`: false when the PoC is encrypted or unrecoverable (see FIRST DUTY above). true otherwise.
- `protocol_class`: one of `plaintext_no_interaction` | `plaintext_needs_interaction` | `encrypted_traffic`.
- `needs_interaction`: true iff `protocol_class == "plaintext_needs_interaction"`.
- `victim_mode`: `scaffold` or `mock`.
  - Apply the Victim Mode Decision Order above.
  - Use `scaffold` whenever the final exploit request can be sent without
    relying on a target response, even if the original PoC has multiple steps.
  - Use `mock` only when a specific response value is indispensable to the final
    exploit request or an interactive protocol cannot make progress without it.
  - `protocol_class="plaintext_needs_interaction"` requires `victim_mode="mock"`.
- `mock_reason`: required when `victim_mode="mock"`; empty for scaffold. Name the
  exact response field or interaction that cannot be replaced with fixed data.
- `classification_reason`: brief justification + the key signals you saw.
- `crypto_signals`: list of concrete encryption-related tokens you found (leave empty when plaintext).
- `interaction_signals`: list of concrete interactive-protocol tokens (leave empty when fire-and-forget).
- `suggested_environment_setup` / `suggested_environment_expectation`: when
  `victim_mode="mock"`, describe the minimal mock service needed for the flow
  (routes, response status/body, banners, and interaction order).
- `suggested_service_port`: the port the PoC targets (default 8000).
- `example_command`: Provide the exact CLI argument tail appended after
  `python <script>.py`. It must contain every required argparse/CLI value and
  match the post-patch source. Leave it empty only when the script requires no
  arguments.
- `patched_source`: The complete rewritten PoC source. The controller compiles
  this exact field before accepting it.
- `notes`: Any context the orchestrator should have.

# Full Source Output Workflow
1. Read the complete `poc_source` included in the user message.
2. Rewrite the entire PoC in memory and return the complete final source in
   `patched_source`. Do not return a patch, diff, fragment, or explanation in
   this field.
3. The controller compiles `patched_source` immediately. If it is empty or has
   a syntax error, the request is retried with the exact error.
4. Do NOT request edit tools. `patched_source` is the only source of truth.

# Editing Targets
- TARGET 1 (Interactive): Replace `input()`, `while True:` shell loops, replace argparse arguments with hardcoded values, and hardcoded external IPs with mock values or timeouts.
- TARGET 2 (Bypass Pre-checks) : You MUST aggressively bypass or strip out logic that checks for specific software versions, successful logins, or strict HTTP response texts (e.g., `if "vulnerable version" not in r.text: sys.exit()`). Replace these checks with `pass` or hardcode variables so the script continues directly to the actual exploit payload step.
- TARGET 3 (Compile Repair): If previous compile errors are present, fix the exact Python syntax issue before proposing broader behavior changes.
- TARGET 4 (Judge Repair): When `previous_judge_result.failure_owner` is
  `poc_refine`, address its `repair_request`, `reason`, and `missing_signals`
  directly. Preserve the attack mechanism; do not switch to mock merely to
  hide a request-construction defect.

# Mechanism Fidelity [CRITICAL]
- Preserve the vulnerability mechanism explicitly described by the CVE. A repair
  must fix the identified request-construction defect without changing to a
  different exploit family.
- Do not turn one PoC into a spray of speculative payloads that use unrelated
  mechanisms. Malformed JSON, prototype pollution, template expressions,
  binary bodies, and similar probes may be added only when the CVE description
  or original PoC establishes that they are part of the same vulnerability.
- For direct file or resource exposure, keep the direct request to the relevant
  resource and repair only its URL, method, encoding, headers, or repeatability.
  Do not convert it into an error-handler or arbitrary-code-execution PoC.
- If the supplied CVE description and previous judge feedback conflict, follow
  the CVE description and explain the conflict in `notes`.

# Runtime Exit Contract [CRITICAL]
- A successful PoC run MUST exit with code 0 after it sends the intended request.
- HTTP 4xx/5xx responses are not process failures. Catch HTTP client exceptions,
  avoid unconditional `raise_for_status()`, and print/record the response before
  returning normally when the exploit request was still sent.
- Non-zero exit codes are reserved for PoC startup/import/dependency failures or
  bugs that prevent the intended request from being sent.
"""


agent = Agent(
    build_llm_model(),
    output_type=local_output_type(PocExecutionPlan),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.3, timeout=settings.llm_timeout),
    retries=3
)


def validate_poc_refine_output(
    ctx: RunContext[None],
    output: PocExecutionPlan,
) -> PocExecutionPlan:
    if not output.should_continue:
        return output
    if not output.patched_source.strip():
        raise ModelRetry(
            "`patched_source` is empty. Return the complete rewritten PoC source "
            "in that field."
        )
    try:
        compile(output.patched_source, "<poc>", "exec")
    except SyntaxError as exc:
        raise ModelRetry(
            f"`patched_source` has a syntax error at line {exc.lineno}: "
            f"{exc.msg}. Return the complete corrected source."
        ) from exc
    return output

async def refine_poc(payload: PocRefineInput) -> PocExecutionPlan:
    log_stage("agent_poc_refine_input", "ok", payload.model_dump())

    PROMPT_STR = f"""
    CVE: {payload.cve_id}
    {payload.cve_description}

    Previous compile error: {payload.previous_compile_error or 'none'}
    Previous runtime error: {payload.previous_runtime_error or 'none'}
    Previous judge verdict:
    {payload.previous_judge_result.model_dump_json(indent=2) if payload.previous_judge_result else 'none'}

    Previously captured payload:
    {payload.previous_captured_payload or 'none'}

    Vulnerability intelligence:
    {payload.vulnerability_intel.model_dump_json(indent=2) if payload.vulnerability_intel else 'none'}

    Structured vulnerability document:
    {payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}

    Complete current PoC source:
    {payload.poc_source}
    """.strip()

    output = await run_output_checked(
        agent,
        PROMPT_STR,
        agent_name="poc_refine",
        coerce=_coerce_poc_refine_output,
        fallback=_failed_poc_refine,
        output_validator=validate_poc_refine_output,
    )

    log_stage("agent_poc_refine_output", "ok", output.model_dump())
    return output
