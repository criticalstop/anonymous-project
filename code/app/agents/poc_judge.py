from __future__ import annotations
import json
import logging
import re
import traceback
from urllib.parse import unquote
from pydantic import BaseModel, Field, ValidationError
from pydantic_ai import Agent, RunContext
from pydantic_ai.exceptions import ModelRetry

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
    ExploitCandidate,
    MockEnvResult,
    PocExecutionPlan,
    PocFailureOwner,
    PocJudgeResult,
    PocVictimMode,
    VulnerabilityDocumentAnalysis,
    VulnerabilityIntel,
)
from pydantic_ai.models import ModelSettings

logger = logging.getLogger("poc2rule")

HTTP_PATH_RE = re.compile(
    r"(?<![\w:/])"
    r"(/[A-Za-z0-9._~!$&'()*+,;=:@%+-]+(?:\?[^\s<>\"']+)?)"
)
DIRECT_REQUEST_RE = re.compile(
    r"\b(?:"
    r"via\s+(?:a\s+)?direct(?:\s+unauthenticated)?\s+request"
    r"|direct(?:ly)?\s+(?:request|access|retrieve|download|read)"
    r"|request\s+for\s+the\s+[/\w.-]+\s+(?:URI|path|file|resource)"
    r")\b",
    re.IGNORECASE,
)
REQUEST_LINE_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+"
    r"(\S+)\s+HTTP/\d(?:\.\d)?",
    re.IGNORECASE,
)


def cve_direct_request_targets(description: str) -> list[str]:
    """Return exact HTTP paths that a direct-access CVE says to request."""
    if not DIRECT_REQUEST_RE.search(description):
        return []
    targets = {
        match.group(1).rstrip(".,;:")
        for match in HTTP_PATH_RE.finditer(description)
    }
    return sorted(target for target in targets if target)


def _normalized_request_path(target: str) -> str:
    return unquote(target.split("?", 1)[0])


def missing_cve_direct_request_targets(
    description: str,
    captured_payload: str,
) -> list[str]:
    """Report CVE-declared direct paths absent from captured HTTP requests."""
    expected = cve_direct_request_targets(description)
    if not expected:
        return []
    observed = {
        _normalized_request_path(match.group(1))
        for match in REQUEST_LINE_RE.finditer(captured_payload)
    }
    return [
        target
        for target in expected
        if _normalized_request_path(target) not in observed
    ]


def _coerce_poc_judge_output(output: str):
    try:
        return (PocJudgeResult.model_validate(json.loads(output)), "ok")
    except ValidationError as e:
        return (None, _classify_validation_error(e))
    except Exception:
        loose = parse_key_value_output(
            output,
            {
                "should_proceed",
                "reason",
                "kept_signals",
                "missing_signals",
                "failure_owner",
                "failure_kind",
                "repair_request",
                "request_sufficient",
                "mock_interaction_ok",
            },
        )
        if loose:
            try:
                return (PocJudgeResult.model_validate(loose), "ok")
            except ValidationError as e:
                return (None, _classify_validation_error(e))
        logger.warning("poc_judge: failed to coerce output:\n%s", traceback.format_exc())
        return (None, "parse")


def _failed_poc_judge(raw: str) -> PocJudgeResult:
    return PocJudgeResult(
        should_proceed=False,
        reason="unstructured output from model: " + raw[:200],
        kept_signals=[],
        missing_signals=["judge_output_not_structured"],
        failure_owner="poc_refine",
        failure_kind="judge_output_not_structured",
        repair_request="Return structured judge output and repair the PoC if needed.",
        request_sufficient=False,
    )


class PocJudgeInput(BaseModel):
    cve_id: str = ""
    cve_description: str
    exploit: ExploitCandidate
    poc_source: str
    captured_payload: str
    poc_returncode: int
    execution_command: str = Field(min_length=1)
    execution_failure: str = ""
    victim_mode: PocVictimMode = PocVictimMode.scaffold
    execution_plan: PocExecutionPlan | None = None
    mock_env_result: MockEnvResult | None = None
    vulnerability_intel: VulnerabilityIntel | None = None
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None

PROMPT = """
You are an expert detection engineer reviewing whether a prepared PoC is suitable for downstream IDS rule generation.

# Environmental Context [CRITICAL]
The target server is either a barebones DUMMY application or a minimal
application-specific mock. It does NOT prove that the real vulnerability is
present. You MUST ignore response status codes and response bodies when judging
whether the exploit request is rule-worthy.

In `scaffold` mode, response-derived IDs, tokens, cookies, and nonces are
intentionally replaced by fixed values or removed. Do NOT reject a PoC merely
because it uses a deterministic dummy workflow ID, session token, or similar
placeholder. Reject only when the final attack request itself cannot be
constructed or replayed.

# CRITICAL: Your judgment criterion is vulnerability exploitation, NOT attack severity
You are NOT a security auditor evaluating whether the PoC is "harmful enough" or "malicious enough". Your sole question is:
**Did the PoC successfully trigger the target vulnerability and send the exploit payload over the network?**

A PoC that triggers a command injection vulnerability by running `id`, `whoami`, `ls`, `pwd`, `cat /etc/passwd`, `sleep`, `ping`, or any other command — no matter how harmless — IS a valid PoC if the payload was delivered through the vulnerability.

Examples of VALID PoCs that MUST be accepted:
- Command injection that runs `id` or `whoami` — proves arbitrary command execution
- SQL injection that extracts `@@version` or `user()` — proves database access
- Path traversal that reads `/etc/passwd` or `/etc/hostname` — proves filesystem access
- SSRF or RCE probe that triggers a DNS lookup or HTTP callback — proves outbound connectivity

Always evaluate: was the exploit payload delivered through the vulnerability mechanism described in the vulnerability intelligence? If yes, approve it regardless of payload severity.

# CVE DESCRIPTION AUTHORITY [CRITICAL]
- The supplied CVE description is the primary source of truth. Do not replace it
  with a remembered exploit pattern for the same product or a guessed technique.
- If the CVE describes direct unauthenticated access to a specific URI, file,
  endpoint, or resource, then a captured direct request for that resource is a
  valid vulnerability trigger. Do not require an unrelated error handler,
  prototype-pollution payload, template expression, malformed JSON body, or
  binary body merely to make the request look more "exploit-specific".
- A simple request can be the complete CVE mechanism. When the CVE is direct
  file or resource exposure, exact method, target path boundary, and relevant
  response evidence may be the strongest available rule anchors.
- Conversely, do not accept a collection of malicious-looking requests when
  those requests exercise mechanisms absent from both the CVE description and
  the original PoC.

Your job:
1. Read the PoC source, the normalized effective execution command, and the HTTP REQUEST payload observed by the victim container.
2. Decide whether the observed REQUEST payload is concrete and relevant enough (contains the exploit signatures, specific paths, headers, or malicious body) to generate a Suricata rule.
3. The controller has already normalized the effective command. A command such
   as `python /workspace/pocs/poc_1.py` is valid even when the source takes no
   CLI arguments. Reject the command only if it is concretely incompatible with
   the PoC's required arguments or cannot execute the script.
4. If the REQUEST payload is missing key exploit signals (e.g., the PoC exited locally before sending the payload because it couldn't find a real target), clearly explain what is missing so the PoC refinement agent can modify the PoC or command.
5. Prefer concise, operational feedback.

# Failure Ownership [CRITICAL]
When rejecting a PoC, assign exactly one primary failure owner:
- `poc_refine`: the PoC or request construction is wrong. Examples include a
  wrong URL, method, headers or body; a missing attack payload; the PoC exiting
  before the request; an unnecessary response dependency; or an incorrect
  victim mode.
- `mock_build`: the PoC request is coherent, but the mock did not provide the
  required prerequisite response or interaction.
  Examples include a token endpoint returning the wrong shape, a required
  endpoint returning an unexpected 404/405, a multi-step connection being
  closed, or a required banner/status/body being absent.

Do not assign `mock_build` merely because a scaffold returned a generic
404/405. In scaffold mode, response status is irrelevant.

Set `failure_owner`, `failure_kind`, and `repair_request` whenever
`should_proceed=false`. If both layers appear wrong, report the first defect
that blocked delivery of the final attack request. Never assign more than one
owner in a verdict.

Output rules:
- `should_proceed` must be true ONLY when the captured REQUEST payload contains sufficient exploit characteristics to write a rule, REGARDLESS of the server's response (e.g., even if the server replied with 404).
- `request_sufficient` must be true when the outbound request can support rule generation.
- In mock mode, `mock_interaction_ok` must state whether the mock supplied the declared prerequisite flow; leave it null in scaffold mode.
- `reason` should be a short explanation suitable for retry feedback, you MUST explain the reject reason while `should_proceed` is set to false.
- `kept_signals` should list request payload signals useful for rule generation.
- `missing_signals` should list important exploit indicators that are absent from the outbound request.
- `failure_owner` must be exactly `poc_refine` or `mock_build` for a rejection, and must be null for acceptance.
- `repair_request` must give the selected owner one concrete repair action.
""".strip()

agent = Agent(
    build_llm_model(),
    output_type=local_output_type(PocJudgeResult),
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.1, timeout=settings.llm_timeout),
    retries=3
)

def require_reject_reason(ctx: RunContext[None], output: PocJudgeResult) -> PocJudgeResult:
    if output.should_proceed:
        if not output.request_sufficient:
            raise ModelRetry(
                "You set `should_proceed=True` but `request_sufficient=False`. "
                "Set both consistently."
            )
        if output.failure_owner is not None:
            raise ModelRetry(
                "An accepted PoC must leave `failure_owner` null."
            )
        return output
    if not output.reason.strip():
        raise ModelRetry(
            "You set `should_proceed=False` but `reason` is empty. "
            "Explain the blocking defect."
        )
    if output.failure_owner not in {
        PocFailureOwner.poc_refine,
        PocFailureOwner.mock_build,
    }:
        raise ModelRetry(
            "You set `should_proceed=False` but did not assign `failure_owner`. "
            "Choose exactly `poc_refine` or `mock_build`."
        )
    if not output.repair_request.strip():
        raise ModelRetry(
            "You set `should_proceed=False` but `repair_request` is empty. "
            "Give the selected owner one concrete repair instruction."
        )
    return output


def _mock_context(result: MockEnvResult | None) -> str:
    if result is None:
        return "none"
    compact = {
        "success": result.success,
        "container_name": result.container_name,
        "listen_port": result.listen_port,
        "stub_kind": result.stub_kind.value,
        "failure_reason": result.failure_reason,
        "notes": result.notes[-5:],
        "judge_history": [
            (
                item.model_dump(mode="json")
                if hasattr(item, "model_dump")
                else item
            )
            for item in result.judge_history[-3:]
        ],
    }
    return json.dumps(compact, ensure_ascii=False, indent=2)



async def judge_poc(payload: PocJudgeInput) -> PocJudgeResult:
    log_stage("agent_poc_judge_input", "ok", payload.model_dump())
    direct_targets = cve_direct_request_targets(payload.cve_description)
    PROMPT_STR = f"""
    CVE: {payload.cve_id}
    {payload.cve_description}

    CVE-declared direct request targets: {direct_targets or 'none'}
    PoC return code: {payload.poc_returncode}
    Victim mode: {payload.victim_mode.value}
    Effective execution command: {payload.execution_command}
    {f"Vulnerability intelligence:{payload.vulnerability_intel.model_dump_json(indent=2)}" if payload.vulnerability_intel else ''}

    Structured vulnerability document:
    {payload.vulnerability_document.model_dump_json(indent=2) if payload.vulnerability_document else 'none'}

    Execution plan:
    {payload.execution_plan.model_dump_json(indent=2) if payload.execution_plan else 'none'}

    Mock environment evidence:
    {_mock_context(payload.mock_env_result)}

    Captured payload:
    {payload.captured_payload or 'none'}

    Execution failure:
    {payload.execution_failure or 'none'}

    PoC source:
    {payload.poc_source}
    """.strip()

    def validate_output(ctx: RunContext[None], output: PocJudgeResult) -> PocJudgeResult:
        output = require_reject_reason(ctx, output)
        missing_direct_targets = missing_cve_direct_request_targets(
            payload.cve_description,
            payload.captured_payload,
        )
        if missing_direct_targets:
            raise ModelRetry(
                "The CVE description explicitly identifies direct request "
                f"target(s) {missing_direct_targets}, but the captured payload "
                "does not contain an exact request to them. Do not accept an "
                "unrelated error-handler, prototype-pollution, template, JSON, "
                "or binary-data probe in place of the CVE-described target."
            )
        if (
            output.should_proceed
            and not payload.captured_payload.strip()
        ):
            raise ModelRetry(
                "A PoC cannot be accepted when no outbound payload was captured."
            )
        if (
            not payload.captured_payload.strip()
            and output.failure_owner == PocFailureOwner.mock_build
        ):
            raise ModelRetry(
                "`mock_build` ownership requires a captured outbound request "
                "that is otherwise sufficient."
            )
        if output.should_proceed and payload.execution_failure:
            raise ModelRetry(
                "A PoC cannot be accepted while it still exits with an execution "
                "failure. Assign the responsible repair owner."
            )
        if payload.victim_mode != PocVictimMode.mock:
            if output.failure_owner == PocFailureOwner.mock_build:
                raise ModelRetry(
                    "A scaffold-mode rejection cannot assign `mock_build`."
                )
            if output.mock_interaction_ok is not None:
                raise ModelRetry(
                    "`mock_interaction_ok` must be null in scaffold mode."
                )
            return output
        if output.should_proceed and output.mock_interaction_ok is not True:
            raise ModelRetry(
                "A mock-mode acceptance requires `mock_interaction_ok=true`."
            )
        if output.failure_owner == PocFailureOwner.mock_build:
            if not output.request_sufficient:
                raise ModelRetry(
                    "`mock_build` ownership requires a sufficient outbound "
                    "attack request (`request_sufficient=true`)."
                )
            if output.mock_interaction_ok is not False:
                raise ModelRetry(
                    "`mock_build` ownership requires "
                    "`mock_interaction_ok=false`."
                )
        if (
            output.failure_owner == PocFailureOwner.poc_refine
            and output.request_sufficient
            and output.mock_interaction_ok is True
        ):
            raise ModelRetry(
                "The request and mock interaction both appear sufficient. "
                "Accept the PoC or identify a concrete missing signal."
            )
        return output

    output = await run_output_checked(
        agent,
        PROMPT_STR,
        agent_name="poc_judge",
        coerce=_coerce_poc_judge_output,
        fallback=_failed_poc_judge,
        output_validator=validate_output,
    )
    log_stage("agent_poc_judge_output", "ok", None, output.model_dump())
    return output
