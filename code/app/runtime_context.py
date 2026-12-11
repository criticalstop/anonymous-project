from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from app.config import ROOT_DIR, settings


def _safe_runtime_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip()).strip("-")
    return (cleaned or "default")[:48]


def _compose_network_name(project: str) -> str:
    return f"{project}_default"


@dataclass(frozen=True)
class RuntimeContext:
    job_id: str
    project_name: str
    network_name: str
    attacker_container: str
    victim_container: str
    suricata_container: str
    workspace_root: Path
    artifact_root: Path
    poc_dir: Path
    rules_path: Path
    logs_dir: Path
    mock_workspace_root: Path
    vuln_workspace_root: Path
    suricata_config_path: Path
    job_compose_file: Path
    is_legacy: bool = False

    @classmethod
    def for_job(cls, job_id: str) -> "RuntimeContext":
        safe_id = _safe_runtime_id(job_id)
        root = (settings.job_root / safe_id).resolve()
        workspace = root / "workspace"
        artifacts = root / "artifacts"
        project = f"poc2rule-job-{safe_id}"
        return cls(
            job_id=job_id,
            project_name=project,
            network_name=_compose_network_name(project),
            attacker_container=f"{project}-attacker",
            victim_container=f"{project}-victim",
            suricata_container=f"{project}-suricata",
            workspace_root=workspace,
            artifact_root=artifacts,
            poc_dir=workspace / "pocs",
            rules_path=artifacts / "rules" / "generated.rules",
            logs_dir=artifacts / "logs",
            mock_workspace_root=workspace / "mock_environment",
            vuln_workspace_root=workspace / "vul_environment",
            suricata_config_path=ROOT_DIR / "docker" / "suricata" / "suricata.yaml",
            job_compose_file=ROOT_DIR / "docker-compose.job.yml",
        )

    @classmethod
    def legacy(cls) -> "RuntimeContext":
        return cls(
            job_id="legacy",
            project_name="poc2rule",
            network_name=settings.docker_network,
            attacker_container="poc2rule-attacker",
            victim_container="poc2rule-victim",
            suricata_container="poc2rule-suricata",
            workspace_root=ROOT_DIR,
            artifact_root=ROOT_DIR,
            poc_dir=settings.poc_dir,
            rules_path=settings.rules_path,
            logs_dir=settings.logs_dir,
            mock_workspace_root=settings.mock_workspace_root,
            vuln_workspace_root=settings.vuln_workspace_root,
            suricata_config_path=ROOT_DIR / "docker" / "suricata" / "suricata.yaml",
            job_compose_file=ROOT_DIR / "docker-compose.job.yml",
            is_legacy=True,
        )

    def create_directories(self) -> None:
        for path in (
            self.workspace_root,
            self.artifact_root,
            self.poc_dir,
            self.rules_path.parent,
            self.logs_dir,
            self.mock_workspace_root,
            self.vuln_workspace_root,
        ):
            path.mkdir(parents=True, exist_ok=True)


_LEGACY_CONTEXT = RuntimeContext.legacy()
_runtime_context: ContextVar[RuntimeContext] = ContextVar(
    "poc2rule_runtime_context",
    default=_LEGACY_CONTEXT,
)


def get_runtime_context() -> RuntimeContext:
    return _runtime_context.get()


def set_runtime_context(context: RuntimeContext) -> Token[RuntimeContext]:
    return _runtime_context.set(context)


def reset_runtime_context(token: Token[RuntimeContext]) -> None:
    _runtime_context.reset(token)


@contextmanager
def runtime_context(context: RuntimeContext) -> Iterator[RuntimeContext]:
    token = set_runtime_context(context)
    try:
        yield context
    finally:
        reset_runtime_context(token)
