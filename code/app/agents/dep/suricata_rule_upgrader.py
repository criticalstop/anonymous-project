from __future__ import annotations

from pydantic import BaseModel, Field
from pydantic_ai import Agent
from pydantic_ai.models import ModelSettings
from typing import Union
from app.llm import build_llm_model
from app.logging_utils import log_stage


class SuricataRuleUpgraderInput(BaseModel):
    cve_id: str
    document: str
    legacy_rules: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)


class SuricataRuleUpgraderResult(BaseModel):
    upgraded_rules: list[str] = Field(default_factory=list)
    changed: bool = False
    notes: str = ""


PROMPT = """
You are an expert Suricata rule migration engineer.

Your task is to upgrade stored Suricata 6 style rules into Suricata 8 compatible rules while preserving the original detection intent.

Requirements:
1. Only transform the rule text itself. Do not rewrite surrounding CVE description.
2. Preserve detection semantics as closely as possible.
3. Buffer Modernization: Replace deprecated keywords with modern HTTP buffers. the only valid http keywords in suricata8 are:
http.accept
http.accept_enc
http.accept_lang
http.host
http.host.raw
http.method
http.referer
http.request_body
http.request_header
http.request_line
http.uri
http.uri.raw
http.user_agent
urilen
http.location
http.response_body
http.response_header
http.response_line
http.server
http.stat_code
http.stat_msg
file.data
http.connection
http.content_len
http.content_type
http.cookie
http.header
http.header.raw
http.header_names
http.protocol
http.start
do not use any other http keywords.
4. Modifier Proximity: Modifiers (`nocase`, `distance`, `within`, `offset`, `depth`, `fast_pattern`) MUST immediately follow the specific `content` or buffer keyword they modify. 
5. Prefer modern HTTP buffers and syntax when a clear upgrade is needed, but do not invent unrelated detection logic.
6. Return one upgraded rule string per input rule.
""".strip()


agent = Agent(
    build_llm_model(),
    #output_type=Union[SuricataRuleUpgraderResult,str],
    output_type=SuricataRuleUpgraderResult,
    system_prompt=PROMPT,
    model_settings=ModelSettings(temperature=0.05),
)


async def upgrade_suricata_rules(payload: SuricataRuleUpgraderInput) -> SuricataRuleUpgraderResult:
    log_stage("agent_suricata_rule_upgrader_input", "ok", payload.model_dump())
    result = await agent.run(
        f"""
CVE: {payload.cve_id}
Metadata: {payload.metadata}
Stored document:
{payload.document}

Legacy rules:
{payload.legacy_rules}
""".strip()
    )
    log_stage("agent_suricata_rule_upgrader_output", "ok", None, result.output.model_dump())
    return result.output
