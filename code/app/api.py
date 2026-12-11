from __future__ import annotations

import hmac
import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    request,
    send_from_directory,
    stream_with_context,
)
from pydantic import BaseModel, Field, ValidationError, model_validator

from app.config import ROOT_DIR, settings
from app.job_store import JobStore, PostgresJobStore
from app.runtime_context import RuntimeContext


CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
TERMINAL_STATUSES = {"succeeded", "failed", "cancelled"}
POC_SUFFIXES = {
    ".py",
    ".http",
    ".txt",
    ".md",
    ".json",
    ".sh",
    ".go",
    ".php",
    ".pl",
    ".lua",
    ".c",
    ".cpp",
    ".cs",
    ".ps1",
    ".sql",
    ".rb",
    ".js",
    ".ts",
    ".java",
    ".xml",
    ".yaml",
    ".yml",
}
DOCUMENT_SUFFIXES = {".md", ".markdown", ".txt"}


class CreateJobRequest(BaseModel):
    cve_id: str = ""
    poc_paths: list[str] = Field(default_factory=list)
    vuln_doc_path: str = ""
    enable_llm_judge: bool = False
    priority: int = Field(default=0, ge=-100, le=100)

    @model_validator(mode="after")
    def validate_source(self) -> "CreateJobRequest":
        if not self.cve_id.strip() and not self.vuln_doc_path.strip():
            raise ValueError(
                "cve_id or vuln_doc_path is required"
            )
        return self


def _json_model(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(mode="json")


def _job_json(job: Any, *, include_result: bool = True) -> dict[str, Any]:
    payload = _json_model(job)
    if not include_result:
        payload.pop("result", None)
    return payload


def _error(message: str, status: int) -> tuple[Response, int]:
    return jsonify({"error": message}), status


def _valid_job_id(job_id: str) -> bool:
    try:
        uuid.UUID(job_id)
        return True
    except ValueError:
        return False


def _request_token() -> str:
    authorization = request.headers.get("Authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return (
        request.headers.get("X-API-Token", "")
        or request.args.get("token", "")
    ).strip()


def _is_authorized() -> bool:
    if not settings.api_token:
        return True
    supplied = _request_token()
    return bool(supplied) and hmac.compare_digest(settings.api_token, supplied)


def _allowed_poc_roots() -> list[Path]:
    return [
        (settings.job_root / "uploads").resolve(),
        settings.poc_dir.resolve(),
        (ROOT_DIR / "scripts" / "prebuilt_pocs").resolve(),
        (ROOT_DIR / "scripts" / "prebuilt_pocs2d").resolve(),
    ]


def _validate_poc_paths(raw_paths: list[str]) -> list[str]:
    roots = _allowed_poc_roots()
    validated: list[str] = []
    for raw_path in raw_paths:
        if not raw_path.strip():
            raise ValueError("poc_paths cannot contain an empty path")
        path = Path(raw_path).expanduser().resolve()
        if path.suffix.lower() not in POC_SUFFIXES:
            raise ValueError(f"unsupported PoC file type: {path.name}")
        if not path.is_file():
            raise ValueError(f"PoC file does not exist: {path}")
        if not any(path == root or root in path.parents for root in roots):
            raise ValueError(
                "PoC path is outside the allowed upload and prebuilt-PoC roots"
            )
        validated.append(str(path))
    return validated


def _validate_document_path(raw_path: str) -> str:
    if not raw_path.strip():
        return ""
    path = Path(raw_path).expanduser().resolve()
    upload_root = (settings.job_root / "uploads").resolve()
    if path.suffix.lower() not in DOCUMENT_SUFFIXES:
        raise ValueError("only .md, .markdown and .txt vulnerability documents are supported")
    if not path.is_file():
        raise ValueError(f"vulnerability document does not exist: {path}")
    if path != upload_root and upload_root not in path.parents:
        raise ValueError("vulnerability document must be uploaded through the API")
    return str(path)


def _save_upload(uploaded: Any, suffixes: set[str]) -> tuple[Response, int]:
    filename = Path(uploaded.filename).name
    suffix = Path(filename).suffix.lower()
    if suffix not in suffixes:
        return _error(
            f"unsupported file type {suffix or '<none>'}; allowed: {', '.join(sorted(suffixes))}",
            422,
        )
    upload_id = uuid.uuid4().hex
    target_dir = (settings.job_root / "uploads" / upload_id).resolve()
    target_dir.mkdir(parents=True, exist_ok=False)
    target = target_dir / filename
    uploaded.save(target)
    return (
        jsonify(
            {
                "id": upload_id,
                "name": filename,
                "path": str(target),
                "size": target.stat().st_size,
            }
        ),
        201,
    )


def create_app(job_store: JobStore | None = None) -> Flask:
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config["JSON_SORT_KEYS"] = False
    app.config["MAX_CONTENT_LENGTH"] = settings.upload_max_bytes
    app.extensions["job_store"] = job_store or PostgresJobStore(settings.database_url)
    app.extensions["job_store_ready"] = False
    app.extensions["job_store_lock"] = threading.Lock()

    def store() -> JobStore:
        return app.extensions["job_store"]

    def ensure_store_ready() -> tuple[Response, int] | None:
        if app.extensions["job_store_ready"]:
            return None
        with app.extensions["job_store_lock"]:
            if app.extensions["job_store_ready"]:
                return None
            try:
                store().initialize()
            except Exception as exc:
                return _error(f"job store unavailable: {exc}", 503)
            app.extensions["job_store_ready"] = True
        return None

    @app.before_request
    def authenticate_and_initialize() -> tuple[Response, int] | None:
        public_path = (
            request.path == "/health"
            or request.path == "/"
            or request.path == "/favicon.ico"
            or request.path == "/api/meta"
            or request.path.startswith("/static/")
        )
        if not public_path and not _is_authorized():
            return _error("unauthorized", 401)
        return ensure_store_ready()

    @app.get("/")
    def index() -> Response:
        return send_from_directory(app.static_folder or "static", "index.html")

    @app.get("/health")
    def health() -> tuple[Response, int]:
        ready_error = ensure_store_ready()
        if ready_error is not None:
            return ready_error
        if not store().health():
            return _error("database unavailable", 503)
        return jsonify({"status": "ok"}), 200

    @app.get("/api/meta")
    def meta() -> tuple[Response, int]:
        return jsonify({"auth_required": bool(settings.api_token)}), 200

    @app.get("/api/templates/vulnerability-document")
    def vulnerability_document_template() -> Response:
        return send_from_directory(
            ROOT_DIR,
            "漏洞文档模板.md",
            as_attachment=True,
            download_name="vulnerability-document-template.md",
        )

    @app.get("/favicon.ico")
    def favicon() -> tuple[str, int]:
        return "", 204

    @app.post("/api/uploads")
    def upload_poc() -> tuple[Response, int]:
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            return _error("multipart field 'file' is required", 422)
        return _save_upload(uploaded, POC_SUFFIXES)

    @app.post("/api/uploads/vulnerability-document")
    def upload_vulnerability_document() -> tuple[Response, int]:
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            return _error("multipart field 'file' is required", 422)
        return _save_upload(uploaded, DOCUMENT_SUFFIXES)

    @app.post("/api/jobs")
    def create_job() -> tuple[Response, int]:
        payload = request.get_json(silent=True)
        if payload is None:
            return _error("JSON request body is required", 422)
        try:
            create_request = CreateJobRequest.model_validate(payload)
        except ValidationError as exc:
            return jsonify({"error": "invalid request", "details": json.loads(exc.json())}), 422
        cve_id = create_request.cve_id.strip().upper()
        if cve_id and not CVE_RE.fullmatch(cve_id):
            return _error("invalid CVE identifier", 422)
        try:
            poc_paths = _validate_poc_paths(create_request.poc_paths)
            vuln_doc_path = _validate_document_path(
                create_request.vuln_doc_path
            )
        except ValueError as exc:
            return _error(str(exc), 422)

        if store().count_active_jobs() >= settings.job_max_active:
            return _error("active job limit reached", 429)

        job = store().create_job(
            cve_id,
            poc_paths=poc_paths,
            vuln_doc_path=vuln_doc_path,
            enable_llm_judge=create_request.enable_llm_judge,
            priority=create_request.priority,
        )
        return jsonify(_json_model(job)), 201

    @app.get("/api/jobs")
    def list_jobs() -> tuple[Response, int]:
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            return _error("limit must be an integer", 422)
        limit = max(1, min(limit, 500))
        return jsonify(
            [
                _job_json(job, include_result=False)
                for job in store().list_jobs(limit)
            ]
        ), 200

    @app.get("/api/jobs/<job_id>")
    def get_job(job_id: str) -> tuple[Response, int]:
        if not _valid_job_id(job_id):
            return _error("job not found", 404)
        job = store().get_job(job_id)
        if job is None:
            return _error("job not found", 404)
        return jsonify(_json_model(job)), 200

    @app.post("/api/jobs/<job_id>/cancel")
    def cancel_job(job_id: str) -> tuple[Response, int]:
        if not _valid_job_id(job_id):
            return _error("job not found or not cancellable", 404)
        job = store().request_cancel(job_id)
        if job is None:
            return _error("job not found or not cancellable", 404)
        return jsonify(_json_model(job)), 200

    @app.get("/api/jobs/<job_id>/events")
    def list_events(job_id: str) -> tuple[Response, int]:
        if not _valid_job_id(job_id):
            return _error("job not found", 404)
        if store().get_job(job_id) is None:
            return _error("job not found", 404)
        try:
            after = max(0, int(request.args.get("after", "0")))
        except ValueError:
            return _error("after must be an integer", 422)
        events = store().list_events(job_id, after)
        return jsonify([_json_model(event) for event in events]), 200

    @app.get("/api/jobs/<job_id>/events/stream")
    def stream_events(job_id: str) -> tuple[Response, int] | Response:
        if not _valid_job_id(job_id):
            return _error("job not found", 404)
        if store().get_job(job_id) is None:
            return _error("job not found", 404)
        try:
            after = max(0, int(request.args.get("after", "0")))
        except ValueError:
            return _error("after must be an integer", 422)

        @stream_with_context
        def event_stream():
            last_id = after
            while True:
                events = store().list_events(job_id, last_id)
                for event in events:
                    last_id = event.id
                    yield (
                        f"id: {event.id}\n"
                        f"event: {event.event_type}\n"
                        f"data: {event.model_dump_json()}\n\n"
                    )
                job = store().get_job(job_id)
                if job is None or (
                    job.status in TERMINAL_STATUSES and not events
                ):
                    break
                time.sleep(max(0.25, min(settings.job_poll_interval, 5.0)))

        return Response(
            event_stream(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/jobs/<job_id>/artifacts")
    def list_artifacts(job_id: str) -> tuple[Response, int]:
        if not _valid_job_id(job_id):
            return _error("job not found", 404)
        job = store().get_job(job_id)
        if job is None:
            return _error("job not found", 404)
        root = RuntimeContext.for_job(job_id).artifact_root.resolve()
        if not root.exists():
            return jsonify({"files": []}), 200
        files = []
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            stat = path.stat()
            files.append(
                {
                    "path": str(path.relative_to(root)),
                    "size": stat.st_size,
                    "modified_at": stat.st_mtime,
                }
            )
        return jsonify({"files": files}), 200

    @app.get("/api/jobs/<job_id>/artifacts/<path:relative_path>")
    def download_artifact(
        job_id: str,
        relative_path: str,
    ) -> tuple[Response, int] | Response:
        if not _valid_job_id(job_id):
            return _error("job not found", 404)
        job = store().get_job(job_id)
        if job is None:
            return _error("job not found", 404)
        root = RuntimeContext.for_job(job_id).artifact_root.resolve()
        target = (root / relative_path).resolve()
        if target != root and root not in target.parents:
            return _error("invalid artifact path", 400)
        if not target.is_file():
            return _error("artifact not found", 404)
        return send_from_directory(root, target.relative_to(root))

    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host=settings.api_host,
        port=settings.api_port,
        threaded=True,
        use_reloader=False,
    )
