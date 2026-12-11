from __future__ import annotations

from app.models import EnvironmentJudgeResult


class EnvironmentValidationFailed(RuntimeError):
    def __init__(self, message: str, judge_history: list[EnvironmentJudgeResult]):
        super().__init__(message)
        self.judge_history = judge_history


class PocUnsupported(RuntimeError):
    def __init__(self, message: str, cve_id: str = "", label: str = ""):
        super().__init__(message)
        self.cve_id = cve_id
        self.label = label


class InfrastructureUnavailable(RuntimeError):
    def __init__(self, message: str, stage: str = ""):
        super().__init__(message)
        self.stage = stage


class JobCancelled(RuntimeError):
    pass
