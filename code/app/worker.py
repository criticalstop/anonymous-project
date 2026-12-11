from __future__ import annotations

import asyncio
import json
import signal
import socket
import threading
import uuid
from typing import Any

from app.config import settings
from app.exceptions import (
    InfrastructureUnavailable,
    JobCancelled,
    PocUnsupported,
)
from app.job_store import JobRecord, JobStore, PostgresJobStore
from app.logging_utils import (
    log_stage,
    reset_job_event_sink,
    reset_token_usage_scope,
    set_job_event_sink,
    set_token_usage_scope,
)
from app.orchestrator.planner import run_workflow
from app.runtime_context import (
    RuntimeContext,
    reset_runtime_context,
    set_runtime_context,
)
from app.runtime_manager import start_job_runtime, stop_job_runtime
from app.workflow_status import workflow_failure_reason, workflow_succeeded


def _compact_event_value(value: Any, max_chars: int = 2000) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        if len(value) <= max_chars:
            return value
        head = max_chars // 2
        tail = max_chars - head
        return (
            value[:head]
            + "\n...[event value truncated]...\n"
            + value[-tail:]
        )
    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return _compact_event_value(str(value), max_chars=max_chars)
    if len(encoded) <= max_chars:
        return json.loads(encoded)
    head = max_chars // 2
    tail = max_chars - head
    return {
        "_truncated": True,
        "original_chars": len(encoded),
        "preview": (
            encoded[:head]
            + "\n...[event value truncated]...\n"
            + encoded[-tail:]
        ),
    }


def _last_failure(state: Any) -> tuple[str, str]:
    for item in reversed(state.history):
        status = str(item.get("status") or "")
        phase = str(item.get("phase") or "")
        if status and status not in {"validation_passed", "negative_validation_passed"}:
            return phase or "workflow", status
    return "workflow", "workflow_failed"


class _Heartbeat:
    def __init__(self, store: JobStore, job_id: str, worker_id: str):
        self.store = store
        self.job_id = job_id
        self.worker_id = worker_id
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=5)

    def _run(self) -> None:
        interval = max(5.0, settings.job_lease_seconds / 3)
        while not self.stop_event.wait(interval):
            self.store.heartbeat(
                self.job_id,
                self.worker_id,
                settings.job_lease_seconds,
            )


async def run_job(
    store: JobStore,
    job: JobRecord,
    worker_id: str,
) -> JobRecord | None:
    runtime = RuntimeContext.for_job(job.id)
    runtime.create_directories()
    runtime_token = set_runtime_context(runtime)
    token_token = set_token_usage_scope()
    heartbeat = _Heartbeat(store, job.id, worker_id)

    def event_sink(
        *,
        stage: str,
        status: str,
        input_data: Any = None,
        output_data: Any = None,
        error: str | None = None,
    ) -> None:
        if store.is_cancel_requested(job.id):
            raise JobCancelled("job cancellation requested")
        store.append_event(
            job.id,
            "stage",
            stage=stage,
            payload={
                "status": status,
                "input": _compact_event_value(input_data),
                "output": _compact_event_value(output_data),
                "error": (error or "")[:4000],
            },
        )

    sink_token = set_job_event_sink(event_sink)
    heartbeat.start()
    try:
        start_result = await asyncio.to_thread(start_job_runtime, runtime)
        if not start_result.success:
            store.append_event(
                job.id,
                "infrastructure_error",
                stage="runtime_start",
                payload={"reason": start_result.failure_reason},
            )
            return store.finish_job(
                job.id,
                status="failed",
                failure_code="infrastructure_unavailable",
                failure_stage="runtime_start",
                failure_reason=start_result.failure_reason,
            )

        state = await asyncio.wait_for(
            run_workflow(
                job.cve_id,
                poc_paths=job.poc_paths or None,
                vuln_doc_path=job.vuln_doc_path,
                enable_llm_judge=job.enable_llm_judge,
                cancel_check=lambda: store.is_cancel_requested(job.id),
            ),
            timeout=settings.job_timeout_seconds,
        )
        result = state.model_dump(mode="json")
        success = workflow_succeeded(state)
        if success:
            return store.finish_job(
                job.id,
                status="succeeded",
                result=result,
            )
        stage, code = _last_failure(state)
        return store.finish_job(
            job.id,
            status="failed",
            result=result,
            failure_code=code,
            failure_stage=stage,
            failure_reason=workflow_failure_reason(state),
        )
    except JobCancelled:
        return store.finish_job(
            job.id,
            status="cancelled",
            failure_code="cancelled",
            failure_stage="cancelled",
            failure_reason="job cancellation requested",
        )
    except TimeoutError:
        return store.finish_job(
            job.id,
            status="failed",
            failure_code="job_timeout",
            failure_stage="worker",
            failure_reason=(
                f"job exceeded timeout of {settings.job_timeout_seconds} seconds"
            ),
        )
    except PocUnsupported as exc:
        return store.finish_job(
            job.id,
            status="failed",
            failure_code="poc_unsupported",
            failure_stage="poc_classify",
            failure_reason=str(exc),
        )
    except InfrastructureUnavailable as exc:
        return store.finish_job(
            job.id,
            status="failed",
            failure_code="infrastructure_unavailable",
            failure_stage=exc.stage or "infrastructure",
            failure_reason=str(exc),
        )
    except Exception as exc:
        log_stage("worker_job", "error", {"job_id": job.id}, error=str(exc))
        return store.finish_job(
            job.id,
            status="failed",
            failure_code="internal_error",
            failure_stage="worker",
            failure_reason=f"{type(exc).__name__}: {exc}",
        )
    finally:
        heartbeat.stop()
        await asyncio.to_thread(stop_job_runtime, runtime)
        reset_job_event_sink(sink_token)
        reset_token_usage_scope(token_token)
        reset_runtime_context(runtime_token)


async def worker_loop(
    store: JobStore | None = None,
    worker_id: str | None = None,
) -> None:
    store = store or PostgresJobStore(settings.database_url)
    worker_id = worker_id or settings.worker_id or (
        f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    )
    store.initialize()
    stop = False

    def request_stop(*_: object) -> None:
        nonlocal stop
        stop = True

    try:
        signal.signal(signal.SIGTERM, request_stop)
        signal.signal(signal.SIGINT, request_stop)
    except ValueError:
        # worker_loop can also be embedded in a non-main thread during tests.
        pass
    while not stop:
        store.recover_expired_jobs()
        job = await asyncio.to_thread(
            store.claim_job,
            worker_id,
            settings.job_lease_seconds,
        )
        if job is None:
            await asyncio.to_thread(
                store.wait_for_work,
                settings.job_poll_interval,
            )
            continue
        store.append_event(job.id, "job.started", stage="started")
        await run_job(store, job, worker_id)
        store.append_event(job.id, "job.finished")


if __name__ == "__main__":
    asyncio.run(worker_loop())
