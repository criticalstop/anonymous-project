from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote_plus

from dotenv import load_dotenv


SOURCE_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(SOURCE_ROOT / ".env")
ROOT_DIR = Path(os.getenv("POC2RULE_PROJECT_ROOT", str(SOURCE_ROOT))).expanduser().resolve()


def _database_url_from_env() -> str:
    configured = os.getenv("DATABASE_URL")
    if configured:
        return configured
    user = quote_plus(os.getenv("POSTGRES_USER", "poc2rule"), safe="")
    password = quote_plus(os.getenv("POSTGRES_PASSWORD", "poc2rule"), safe="")
    database = quote_plus(os.getenv("POSTGRES_DB", "poc2rule"), safe="")
    host = os.getenv("POSTGRES_HOST", "127.0.0.1")
    port = os.getenv("POSTGRES_PORT", "5432")
    return f"postgresql://{user}:{password}@{host}:{port}/{database}"


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_csv(name: str) -> list[str]:
    return [
        value.strip()
        for value in os.getenv(name, "").split(",")
        if value.strip()
    ]


@dataclass
class Settings:
    llm_model: str = os.getenv("LLM_MODEL", "openai-chat:gpt-5.4")
    llm_timeout: float = float(os.getenv("LLM_TIMEOUT", "300"))
    llm_network_max_retries: int = int(os.getenv("LLM_NETWORK_MAX_RETRIES", "2"))
    llm_sdk_max_retries: int = int(os.getenv("LLM_SDK_MAX_RETRIES", "0"))
    llm_max_retries: int = int(os.getenv("LLM_MAX_RETRIES", "6"))
    llm_tool_calls_limit: int = int(os.getenv("LLM_TOOL_CALLS_LIMIT", "50"))
    local_llm_output_check: bool = str(os.getenv("LOCAL_LLM_OUTPUT_CHECK", "false")).strip().lower() in ("1", "true", "yes", "on")
    max_iterations: int = int(os.getenv("MAX_ITERATIONS", "3"))
    suricata_image: str = os.getenv("SURICATA_IMAGE", "jasonish/suricata:latest")
    suricata_alert_timeout: float = float(os.getenv("SURICATA_ALERT_TIMEOUT", "5"))
    docker_network: str = os.getenv("DOCKER_NETWORK", "poc2rule-net")
    env_judge_image: str = os.getenv("ENV_JUDGE_IMAGE", "nicolaka/netshoot:latest")
    env_judge_max_retries: int = int(os.getenv("ENV_JUDGE_MAX_RETRIES", "2"))
    env_judge_timeout: int = int(os.getenv("ENV_JUDGE_TIMEOUT", "30"))
    env_workflow_request_limit: int = int(os.getenv("ENV_WORKFLOW_REQUEST_LIMIT", "100"))
    env_executor_request_limit: int = int(os.getenv("ENV_EXECUTOR_REQUEST_LIMIT", "30"))
    env_judge_request_limit: int = int(os.getenv("ENV_JUDGE_REQUEST_LIMIT", "10"))
    mock_max_iterations: int = int(os.getenv("MOCK_MAX_ITERATIONS", "2"))
    mock_repair_max_attempts: int = int(os.getenv("MOCK_REPAIR_MAX_ATTEMPTS", "2"))
    mock_interaction_timeout: int = int(os.getenv("MOCK_INTERACTION_TIMEOUT", "180"))
    mock_judge_request_limit: int = int(os.getenv("MOCK_JUDGE_REQUEST_LIMIT", "20"))
    mock_judge_per_step_timeout: int = int(os.getenv("MOCK_JUDGE_PER_STEP_TIMEOUT", "30"))
    mock_virtual_image: str = os.getenv("MOCK_VIRTUAL_IMAGE", "poc2rule-victim")
    victim_base_url: str = os.getenv("VICTIM_BASE_URL", "http://victim:8000")
    web_search_url: str = os.getenv("WEB_SEARCH_URL", "http://127.0.0.1:3210")
    web_search_timeout: int = int(os.getenv("WEB_SEARCH_TIMEOUT", "20"))
    openwebsearch_mcp_url: str = os.getenv("OPENWEBSEARCH_MCP_URL", "http://127.0.0.1:3210/mcp")
    openwebsearch_engines: list[str] = field(default_factory=lambda: [engine.strip() for engine in os.getenv("OPENWEBSEARCH_ENGINES", "bing").split(",") if engine.strip()])
    openwebsearch_search_limit: int = int(os.getenv("OPENWEBSEARCH_SEARCH_LIMIT", "10"))
    openwebsearch_fetch_max_chars: int = int(os.getenv("OPENWEBSEARCH_FETCH_MAX_CHARS", "12000"))
    openwebsearch_max_fetch_urls: int = int(os.getenv("OPENWEBSEARCH_MAX_FETCH_URLS", "10"))
    api_host: str = os.getenv("API_HOST", "127.0.0.1")
    api_port: int = int(os.getenv("API_PORT", "8080"))
    api_token: str = os.getenv("POC2RULE_API_TOKEN", "")
    job_root: Path = field(default_factory=lambda: Path(os.getenv("JOB_ROOT", str(ROOT_DIR / "jobs"))))
    database_url: str = field(default_factory=_database_url_from_env)
    job_poll_interval: float = float(os.getenv("JOB_POLL_INTERVAL", "2"))
    job_lease_seconds: int = int(os.getenv("JOB_LEASE_SECONDS", "600"))
    job_timeout_seconds: int = int(os.getenv("JOB_TIMEOUT_SECONDS", "7200"))
    job_max_active: int = int(os.getenv("JOB_MAX_ACTIVE", "10"))
    upload_max_bytes: int = int(os.getenv("UPLOAD_MAX_BYTES", str(10 * 1024 * 1024)))
    worker_id: str = os.getenv("WORKER_ID", "")
    logs_dir: Path = field(default_factory=lambda: ROOT_DIR / "logs")
    evidence_dir: Path = field(default_factory=lambda: ROOT_DIR / "logs" / "evidence")
    rules_path: Path = field(default_factory=lambda: ROOT_DIR / "docker" / "suricata" / "rules" / "generated.rules")
    chroma_dir: Path = field(default_factory=lambda: ROOT_DIR / "data" / "chroma")
    poc_dir: Path = field(default_factory=lambda: ROOT_DIR / "docker" / "attacker" / "pocs")
    mock_workspace_root: Path = field(
        default_factory=lambda: Path(
            os.getenv("MOCK_WORKSPACE_ROOT", str(ROOT_DIR / "docker" / "mock_environment"))
        )
    )
    vuln_workspace_root: Path = field(
        default_factory=lambda: Path(
            os.getenv("VULN_WORKSPACE_ROOT", str(ROOT_DIR / "docker" / "vul_environment"))
        )
    )
    max_neg_poc: int = int(os.getenv("MAX_NEGATIVE_POCS", "3"))
    negative_poc_max_rounds: int = int(os.getenv("NEGATIVE_POC_MAX_ROUNDS", "2"))
    negative_poc_stage_timeout: int = int(os.getenv("NEGATIVE_POC_STAGE_TIMEOUT", "300"))
    experiment_arm: str = os.getenv("EXPERIMENT_ARM", "full")
    use_ttp_few_shot: bool = _env_bool("USE_TTP_FEW_SHOT", True)
    ttp_few_shot_exclude_cves: list[str] = field(
        default_factory=lambda: _env_csv("TTP_FEW_SHOT_EXCLUDE_CVES")
    )
    use_negative_pocs: bool = _env_bool("USE_NEGATIVE_POCS", True)
    use_missed_positive_generalization: bool = _env_bool(
        "USE_MISSED_POSITIVE_GENERALIZATION",
        True,
    )
    use_semantic_poc_variants: bool = _env_bool(
        "USE_SEMANTIC_POC_VARIANTS",
        True,
    )
    max_variant_pocs: int = int(os.getenv("MAX_VARIENT_POCS", "3"))
    use_poc_variant_judge: bool = _env_bool("USE_POC_VARIANT_JUDGE", True)
    semantic_variant_max_attempts: int = int(
        os.getenv("SEMANTIC_VARIANT_MAX_ATTEMPTS", "2")
    )
    python_env_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("PYTHON_ENV_PATH", "/home/flowteam/miniconda3/envs/zcwtest/")
        )
    )


settings = Settings()
