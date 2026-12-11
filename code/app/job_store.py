from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from pydantic import BaseModel, Field

from app.paths import SQL_ROOT


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class JobRecord(BaseModel):
    id: str
    cve_id: str
    status: str = "queued"
    priority: int = 0
    attempt: int = 0
    max_attempts: int = 1
    worker_id: str = ""
    lease_expires_at: datetime | None = None
    cancel_requested: bool = False
    current_stage: str = ""
    poc_paths: list[str] = Field(default_factory=list)
    vuln_doc_path: str = ""
    enable_llm_judge: bool = False
    result: dict[str, Any] | None = None
    failure_code: str = ""
    failure_stage: str = ""
    failure_reason: str = ""
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class JobEvent(BaseModel):
    id: int
    job_id: str
    event_type: str
    stage: str = ""
    iteration: int | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class JobStore(Protocol):
    def initialize(self) -> None: ...

    def health(self) -> bool: ...

    def count_active_jobs(self) -> int: ...

    def create_job(
        self,
        cve_id: str,
        *,
        poc_paths: list[str] | None = None,
        vuln_doc_path: str = "",
        enable_llm_judge: bool = False,
        priority: int = 0,
    ) -> JobRecord: ...

    def get_job(self, job_id: str) -> JobRecord | None: ...

    def list_jobs(self, limit: int = 100) -> list[JobRecord]: ...

    def claim_job(self, worker_id: str, lease_seconds: int) -> JobRecord | None: ...

    def wait_for_work(self, timeout: float) -> None: ...

    def heartbeat(self, job_id: str, worker_id: str, lease_seconds: int) -> bool: ...

    def append_event(
        self,
        job_id: str,
        event_type: str,
        *,
        stage: str = "",
        iteration: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> JobEvent: ...

    def list_events(self, job_id: str, after_id: int = 0) -> list[JobEvent]: ...

    def request_cancel(self, job_id: str) -> JobRecord | None: ...

    def is_cancel_requested(self, job_id: str) -> bool: ...

    def finish_job(
        self,
        job_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        failure_code: str = "",
        failure_stage: str = "",
        failure_reason: str = "",
    ) -> JobRecord | None: ...

    def recover_expired_jobs(self) -> int: ...


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


class PostgresJobStore:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def _connect(self):
        import psycopg

        return psycopg.connect(self.dsn)

    def initialize(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                for schema_path in sorted(SQL_ROOT.glob("*.sql")):
                    cur.execute(schema_path.read_text(encoding="utf-8"))
            conn.commit()

    def health(self) -> bool:
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
            return True
        except Exception:
            return False

    def count_active_jobs(self) -> int:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT count(*) FROM jobs WHERE status IN ('queued','running')"
                )
                row = cur.fetchone()
        return int(row[0]) if row else 0

    def _row_to_job(self, row: tuple[Any, ...]) -> JobRecord:
        return JobRecord(
            id=str(row[0]),
            cve_id=row[1],
            status=row[2],
            priority=row[3],
            attempt=row[4],
            max_attempts=row[5],
            worker_id=row[6],
            lease_expires_at=row[7],
            cancel_requested=row[8],
            current_stage=row[9],
            poc_paths=row[10] or [],
            vuln_doc_path=row[11],
            enable_llm_judge=row[12],
            result=row[13],
            failure_code=row[14],
            failure_stage=row[15],
            failure_reason=row[16],
            created_at=row[17],
            updated_at=row[18],
            started_at=row[19],
            finished_at=row[20],
        )

    @staticmethod
    def _job_columns(prefix: str = "") -> str:
        columns = (
            "id",
            "cve_id",
            "status",
            "priority",
            "attempt",
            "max_attempts",
            "worker_id",
            "lease_expires_at",
            "cancel_requested",
            "current_stage",
            "poc_paths",
            "vuln_doc_path",
            "enable_llm_judge",
            "result",
            "failure_code",
            "failure_stage",
            "failure_reason",
            "created_at",
            "updated_at",
            "started_at",
            "finished_at",
        )
        return ",".join(f"{prefix}{column}" for column in columns)

    def create_job(
        self,
        cve_id: str,
        *,
        poc_paths: list[str] | None = None,
        vuln_doc_path: str = "",
        enable_llm_judge: bool = False,
        priority: int = 0,
    ) -> JobRecord:
        job_id = str(uuid.uuid4())
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    INSERT INTO jobs
                        (id, cve_id, status, priority, poc_paths, vuln_doc_path, enable_llm_judge)
                    VALUES (%s, %s, 'queued', %s, %s::jsonb, %s, %s)
                    RETURNING {self._job_columns('jobs.')}
                    """,
                    (
                        job_id,
                        cve_id,
                        priority,
                        json.dumps(poc_paths or []),
                        vuln_doc_path,
                        enable_llm_judge,
                    ),
                )
                row = cur.fetchone()
                cur.execute("SELECT pg_notify('poc2rule_jobs', %s)", (job_id,))
            conn.commit()
        assert row is not None
        return self._row_to_job(row)

    def get_job(self, job_id: str) -> JobRecord | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT {self._job_columns()} FROM jobs WHERE id=%s",
                    (job_id,),
                )
                row = cur.fetchone()
        return self._row_to_job(row) if row else None

    def list_jobs(self, limit: int = 100) -> list[JobRecord]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT {self._job_columns()}
                    FROM jobs
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (max(1, min(limit, 500)),),
                )
                rows = cur.fetchall()
        return [self._row_to_job(row) for row in rows]

    def claim_job(self, worker_id: str, lease_seconds: int) -> JobRecord | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    WITH next_job AS (
                        SELECT id
                        FROM jobs
                        WHERE status='queued'
                        ORDER BY priority DESC, created_at ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE jobs
                    SET status='running',
                        worker_id=%s,
                        attempt=attempt+1,
                        lease_expires_at=now() + (%s * interval '1 second'),
                        started_at=COALESCE(started_at, now()),
                        updated_at=now()
                    FROM next_job
                    WHERE jobs.id=next_job.id
                    RETURNING {self._job_columns('jobs.')}
                    """,
                    (worker_id, lease_seconds),
                )
                row = cur.fetchone()
            conn.commit()
        return self._row_to_job(row) if row else None

    def wait_for_work(self, timeout: float) -> None:
        """Block until a job notification arrives or the timeout elapses."""
        try:
            import psycopg

            with psycopg.connect(self.dsn, autocommit=True) as conn:
                conn.execute("LISTEN poc2rule_jobs")
                conn.execute("SELECT 1")
                conn.notifies(timeout=max(0.0, timeout), stop_after=1).__next__()
        except StopIteration:
            return
        except Exception:
            # Polling remains the fallback when PostgreSQL notifications are
            # unavailable; the worker must not exit because LISTEN failed.
            time.sleep(max(0.0, timeout))

    def heartbeat(self, job_id: str, worker_id: str, lease_seconds: int) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE jobs
                    SET lease_expires_at=now() + (%s * interval '1 second'),
                        updated_at=now()
                    WHERE id=%s AND worker_id=%s AND status='running'
                    """,
                    (lease_seconds, job_id, worker_id),
                )
                changed = cur.rowcount == 1
            conn.commit()
        return changed

    def append_event(
        self,
        job_id: str,
        event_type: str,
        *,
        stage: str = "",
        iteration: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> JobEvent:
        safe_payload = _jsonable(payload or {})
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO job_events
                        (job_id,event_type,stage,iteration,payload)
                    VALUES (%s,%s,%s,%s,%s::jsonb)
                    RETURNING id,job_id,event_type,stage,iteration,payload,created_at
                    """,
                    (
                        job_id,
                        event_type,
                        stage,
                        iteration,
                        json.dumps(safe_payload),
                    ),
                )
                row = cur.fetchone()
                if stage:
                    cur.execute(
                        """
                        UPDATE jobs
                        SET current_stage=%s, updated_at=now()
                        WHERE id=%s
                        """,
                        (stage, job_id),
                    )
                cur.execute("SELECT pg_notify('poc2rule_events', %s)", (job_id,))
            conn.commit()
        assert row is not None
        return JobEvent(
            id=row[0],
            job_id=str(row[1]),
            event_type=row[2],
            stage=row[3],
            iteration=row[4],
            payload=row[5] or {},
            created_at=row[6],
        )

    def list_events(self, job_id: str, after_id: int = 0) -> list[JobEvent]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id,job_id,event_type,stage,iteration,payload,created_at
                    FROM job_events
                    WHERE job_id=%s AND id>%s
                    ORDER BY id ASC
                    """,
                    (job_id, max(0, after_id)),
                )
                rows = cur.fetchall()
        return [
            JobEvent(
                id=row[0],
                job_id=str(row[1]),
                event_type=row[2],
                stage=row[3],
                iteration=row[4],
                payload=row[5] or {},
                created_at=row[6],
            )
            for row in rows
        ]

    def request_cancel(self, job_id: str) -> JobRecord | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    UPDATE jobs
                    SET cancel_requested=TRUE,
                        status=CASE
                            WHEN status='queued' THEN 'cancelled'
                            ELSE status
                        END,
                        failure_code=CASE
                            WHEN status='queued' THEN 'cancelled'
                            ELSE failure_code
                        END,
                        failure_stage=CASE
                            WHEN status='queued' THEN 'cancelled'
                            ELSE failure_stage
                        END,
                        failure_reason=CASE
                            WHEN status='queued' THEN 'job cancellation requested'
                            ELSE failure_reason
                        END,
                        finished_at=CASE
                            WHEN status='queued' THEN now()
                            ELSE finished_at
                        END,
                        updated_at=now()
                    WHERE id=%s AND status IN ('queued','running')
                    RETURNING {self._job_columns()}
                    """,
                    (job_id,),
                )
                row = cur.fetchone()
                cur.execute("SELECT pg_notify('poc2rule_cancel', %s)", (job_id,))
            conn.commit()
        return self._row_to_job(row) if row else None

    def is_cancel_requested(self, job_id: str) -> bool:
        job = self.get_job(job_id)
        return bool(job and job.cancel_requested)

    def finish_job(
        self,
        job_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        failure_code: str = "",
        failure_stage: str = "",
        failure_reason: str = "",
    ) -> JobRecord | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    UPDATE jobs
                    SET status=%s,
                        result=%s::jsonb,
                        failure_code=%s,
                        failure_stage=%s,
                        failure_reason=%s,
                        finished_at=now(),
                        updated_at=now()
                    WHERE id=%s
                    RETURNING {self._job_columns()}
                    """,
                    (
                        status,
                        json.dumps(_jsonable(result)) if result is not None else None,
                        failure_code,
                        failure_stage,
                        failure_reason,
                        job_id,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        return self._row_to_job(row) if row else None

    def recover_expired_jobs(self) -> int:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE jobs
                    SET status=CASE
                            WHEN cancel_requested THEN 'cancelled'
                            WHEN attempt >= max_attempts THEN 'failed'
                            ELSE 'queued'
                        END,
                        worker_id='',
                        lease_expires_at=NULL,
                        failure_code='worker_lost',
                        failure_stage='worker_lease',
                        failure_reason=CASE
                            WHEN cancel_requested THEN 'job cancellation requested'
                            WHEN attempt >= max_attempts THEN 'worker lease expired; retry budget exhausted'
                            ELSE 'worker lease expired; task requeued'
                        END,
                        finished_at=CASE
                            WHEN cancel_requested OR attempt >= max_attempts THEN now()
                            ELSE NULL
                        END,
                        updated_at=now()
                    WHERE status='running'
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at < now()
                    """
                )
                changed = cur.rowcount
            conn.commit()
        return changed


class InMemoryJobStore:
    """Thread-safe JobStore for API and Worker unit tests."""

    def __init__(self):
        self._lock = threading.RLock()
        self._jobs: dict[str, JobRecord] = {}
        self._events: dict[str, list[JobEvent]] = {}
        self._next_event_id = 1
        self._wake_event = threading.Event()

    def initialize(self) -> None:
        return None

    def health(self) -> bool:
        return True

    def count_active_jobs(self) -> int:
        with self._lock:
            return sum(
                job.status in {"queued", "running"} for job in self._jobs.values()
            )

    def create_job(
        self,
        cve_id: str,
        *,
        poc_paths: list[str] | None = None,
        vuln_doc_path: str = "",
        enable_llm_judge: bool = False,
        priority: int = 0,
    ) -> JobRecord:
        now = utcnow()
        job = JobRecord(
            id=str(uuid.uuid4()),
            cve_id=cve_id,
            priority=priority,
            poc_paths=list(poc_paths or []),
            vuln_doc_path=vuln_doc_path,
            enable_llm_judge=enable_llm_judge,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._jobs[job.id] = job
            self._events[job.id] = []
            self._wake_event.set()
        return job

    def get_job(self, job_id: str) -> JobRecord | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.model_copy(deep=True) if job else None

    def list_jobs(self, limit: int = 100) -> list[JobRecord]:
        with self._lock:
            jobs = sorted(
                self._jobs.values(),
                key=lambda job: job.created_at,
                reverse=True,
            )[: max(1, min(limit, 500))]
            return [job.model_copy(deep=True) for job in jobs]

    def claim_job(self, worker_id: str, lease_seconds: int) -> JobRecord | None:
        with self._lock:
            self._wake_event.clear()
            queued = sorted(
                (job for job in self._jobs.values() if job.status == "queued"),
                key=lambda job: (-job.priority, job.created_at),
            )
            if not queued:
                return None
            job = queued[0]
            now = utcnow()
            job.status = "running"
            job.worker_id = worker_id
            job.attempt += 1
            job.lease_expires_at = now + timedelta(seconds=lease_seconds)
            job.started_at = job.started_at or now
            job.updated_at = now
            return job.model_copy(deep=True)

    def wait_for_work(self, timeout: float) -> None:
        self._wake_event.wait(max(0.0, timeout))

    def heartbeat(self, job_id: str, worker_id: str, lease_seconds: int) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job.status != "running" or job.worker_id != worker_id:
                return False
            job.lease_expires_at = utcnow() + timedelta(seconds=lease_seconds)
            job.updated_at = utcnow()
            return True

    def append_event(
        self,
        job_id: str,
        event_type: str,
        *,
        stage: str = "",
        iteration: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> JobEvent:
        with self._lock:
            event = JobEvent(
                id=self._next_event_id,
                job_id=job_id,
                event_type=event_type,
                stage=stage,
                iteration=iteration,
                payload=_jsonable(payload or {}),
                created_at=utcnow(),
            )
            self._next_event_id += 1
            self._events.setdefault(job_id, []).append(event)
            job = self._jobs.get(job_id)
            if job and stage:
                job.current_stage = stage
                job.updated_at = utcnow()
            return event.model_copy(deep=True)

    def list_events(self, job_id: str, after_id: int = 0) -> list[JobEvent]:
        with self._lock:
            return [
                event.model_copy(deep=True)
                for event in self._events.get(job_id, [])
                if event.id > after_id
            ]

    def request_cancel(self, job_id: str) -> JobRecord | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job.status not in {"queued", "running"}:
                return None
            job.cancel_requested = True
            if job.status == "queued":
                job.status = "cancelled"
                job.failure_code = "cancelled"
                job.failure_stage = "cancelled"
                job.failure_reason = "job cancellation requested"
                job.finished_at = utcnow()
            job.updated_at = utcnow()
            return job.model_copy(deep=True)

    def is_cancel_requested(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            return bool(job and job.cancel_requested)

    def finish_job(
        self,
        job_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        failure_code: str = "",
        failure_stage: str = "",
        failure_reason: str = "",
    ) -> JobRecord | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            job.status = status
            job.result = _jsonable(result) if result is not None else None
            job.failure_code = failure_code
            job.failure_stage = failure_stage
            job.failure_reason = failure_reason
            job.finished_at = utcnow()
            job.updated_at = utcnow()
            return job.model_copy(deep=True)

    def recover_expired_jobs(self) -> int:
        now = utcnow()
        changed = 0
        with self._lock:
            for job in self._jobs.values():
                if (
                    job.status == "running"
                    and job.lease_expires_at is not None
                    and job.lease_expires_at < now
                ):
                    if job.cancel_requested:
                        job.status = "cancelled"
                        job.failure_reason = "job cancellation requested"
                    elif job.attempt >= job.max_attempts:
                        job.status = "failed"
                        job.failure_reason = (
                            "worker lease expired; retry budget exhausted"
                        )
                    else:
                        job.status = "queued"
                        job.failure_reason = "worker lease expired; task requeued"
                        self._wake_event.set()
                    job.worker_id = ""
                    job.lease_expires_at = None
                    job.failure_code = "worker_lost"
                    job.failure_stage = "worker_lease"
                    if job.status != "queued":
                        job.finished_at = now
                    changed += 1
        return changed
