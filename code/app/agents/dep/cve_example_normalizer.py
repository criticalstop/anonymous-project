from __future__ import annotations

from pydantic import BaseModel
from pydantic_ai import Agent
from pydantic_ai.models import ModelSettings
from typing import Union
from app.llm import build_llm_model
from app.logging_utils import log_stage


class CveExampleNormalizerInput(BaseModel):
    cve_id: str
    description: str
    detection_methods: list[str]
    suricata_rules: list[str]


class CveExampleNormalizerResult(BaseModel):
    detected_format: str = "unsupported"
    normalized_python_poc: str = ""
    kept_signals: list[str] = []
    dropped_signals: list[str] = []
    notes: str = ""


PROMPT = """
You normalize stored CVE detection examples for few-shot retrieval in a defensive detection-engineering system.

Your task:
1. Read the CVE description, raw detection-method snippets, and Suricata rules.
2. Infer which parts of the provided PoC/detection snippets are actually relevant to the detection rule.
3. Remove unrelated noise or non-essential details.
4. If the detection method is an HTTP request snippet, pseudocode, or similar non-Python text, convert it into a minimal Python script using requests.

Requirements:
- Output must be a complete Python snippet when enough request information exists.
- Focus on network-request structure relevant to the rule, not exploitation side effects.
- Use http://victim:8000 unless a better local path is clearly implied.
- Do not include markdown fences.
- detected_format should be one of: python, http_request, pseudocode, unsupported.
""".strip()


agent = Agent(
    build_llm_model(),
    #output_type=Union[CveExampleNormalizerResult,str],
    output_type=CveExampleNormalizerResult,
    system_prompt=PROMPT,
    #model_settings=ModelSettings(temperature=0.1),
)


async def normalize_cve_example(payload: CveExampleNormalizerInput) -> CveExampleNormalizerResult:
    log_stage("agent_cve_example_normalizer_input", "ok", payload.model_dump())
    result = await agent.run(
        f"""
CVE: {payload.cve_id}
Description: {payload.description}
Detection methods: {payload.detection_methods}
Suricata rules: {payload.suricata_rules}
""".strip()
    )
    log_stage("agent_cve_example_normalizer_output", "ok", None, result.output.model_dump())
    return result.output
