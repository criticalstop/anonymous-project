const state = {
  jobs: [],
  selectedId: "",
  eventSource: null,
  lastEventId: 0,
  refreshTimer: null,
  initializeRun: 0,
};

const elements = {
  token: document.querySelector("#api-token"),
  connection: document.querySelector("#connection-state"),
  form: document.querySelector("#job-form"),
  createButton: document.querySelector("#create-button"),
  formMessage: document.querySelector("#form-message"),
  jobList: document.querySelector("#job-list"),
  refreshJobs: document.querySelector("#refresh-jobs"),
  detailTitle: document.querySelector("#detail-title"),
  detailSubtitle: document.querySelector("#detail-subtitle"),
  jobFacts: document.querySelector("#job-facts"),
  cancel: document.querySelector("#cancel-job"),
  artifactList: document.querySelector("#artifact-list"),
  refreshArtifacts: document.querySelector("#refresh-artifacts"),
  eventList: document.querySelector("#event-list"),
  clearEvents: document.querySelector("#clear-events"),
  docTemplateLink: document.querySelector("#doc-template-link"),
};

function tokenValue() {
  return elements.token.value.trim();
}

function authHeaders() {
  const token = tokenValue();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  for (const [name, value] of Object.entries(authHeaders())) {
    headers.set(name, value);
  }
  if (options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(path, { ...options, headers });
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json")
    ? await response.json()
    : await response.text();
  if (!response.ok) {
    const message = body && body.error ? body.error : `HTTP ${response.status}`;
    throw new Error(message);
  }
  return body;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function formatTime(value) {
  if (!value) return "-";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? value : date.toLocaleString();
}

function formatEventValue(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch (_) {
    return String(value);
  }
}

function isEmptyEventValue(value) {
  if (value === null || value === undefined || value === "") return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === "object") return Object.keys(value).length === 0;
  return false;
}

function summarizeEventValue(value) {
  if (isEmptyEventValue(value)) return "";
  if (typeof value !== "object") return String(value);
  if (Array.isArray(value)) return `${value.length} 项`;
  const preferred = [
    "summary",
    "reason",
    "failure_reason",
    "classification_reason",
    "message",
    "status",
    "agent",
    "tool",
    "stage",
    "cve_id",
    "poc_label",
  ];
  const parts = preferred
    .map((key) => value[key])
    .filter((item) => item !== undefined && item !== null && item !== "")
    .map((item) => String(item));
  if (parts.length) return parts.slice(0, 3).join(" · ");
  const keys = Object.keys(value);
  return keys.length ? keys.slice(0, 5).join(", ") : "结构化数据";
}

function eventSummary(event) {
  const payload = event.payload || {};
  if (payload.error) return String(payload.error);
  const outputSummary = summarizeEventValue(payload.output);
  if (outputSummary) return outputSummary;
  const inputSummary = summarizeEventValue(payload.input);
  if (inputSummary) return inputSummary;
  if (payload.reason) return String(payload.reason);
  return event.event_type || "事件";
}

function renderEventDetails(event) {
  const payload = event.payload || {};
  const details = [];
  if (!isEmptyEventValue(payload.output)) {
    details.push(
      `<details class="event-detail"><summary>输出</summary><pre>${escapeHtml(formatEventValue(payload.output))}</pre></details>`,
    );
  }
  if (!isEmptyEventValue(payload.input)) {
    details.push(
      `<details class="event-detail"><summary>输入</summary><pre>${escapeHtml(formatEventValue(payload.input))}</pre></details>`,
    );
  }
  if (payload.reason && payload.reason !== payload.error) {
    details.push(
      `<details class="event-detail"><summary>原因</summary><pre>${escapeHtml(formatEventValue(payload.reason))}</pre></details>`,
    );
  }
  return details.join("");
}

function statusLabel(status) {
  return {
    queued: "排队中",
    running: "运行中",
    succeeded: "成功",
    failed: "失败",
    cancelled: "已取消",
  }[status] || status;
}

async function checkHealth() {
  try {
    await api("/health");
    elements.connection.textContent = "已连接";
    elements.connection.className = "state-dot ok";
  } catch (error) {
    elements.connection.textContent = "连接失败";
    elements.connection.className = "state-dot error";
  }
}

async function initialize() {
  const run = ++state.initializeRun;
  try {
    const meta = await api("/api/meta");
    if (run !== state.initializeRun) return;
    const templateQuery = tokenValue()
      ? `?token=${encodeURIComponent(tokenValue())}`
      : "";
    elements.docTemplateLink.href = `/api/templates/vulnerability-document${templateQuery}`;
    await checkHealth();
    if (run !== state.initializeRun) return;
    if (!meta.auth_required || tokenValue()) {
      await loadJobs();
    } else {
      elements.jobList.innerHTML = '<p class="empty-state">输入 API Token 后加载任务</p>';
    }
  } catch (error) {
    elements.connection.textContent = "连接失败";
    elements.connection.className = "state-dot error";
    elements.jobList.innerHTML = `<p class="empty-state">${escapeHtml(error.message)}</p>`;
  }
}

async function loadJobs() {
  try {
    state.jobs = await api("/api/jobs?limit=200");
    renderJobs();
  } catch (error) {
    elements.jobList.innerHTML = `<p class="empty-state">${escapeHtml(error.message)}</p>`;
  }
}

function renderJobs() {
  if (!state.jobs.length) {
    elements.jobList.innerHTML = '<p class="empty-state">暂无任务</p>';
    return;
  }
  elements.jobList.innerHTML = state.jobs.map((job) => `
    <button class="job-item ${job.id === state.selectedId ? "selected" : ""}" type="button" data-job-id="${escapeHtml(job.id)}">
      <span>
        <span class="job-cve">${escapeHtml(job.cve_id || "漏洞文档任务")}</span>
        <span class="job-meta">${escapeHtml(job.id.slice(0, 8))} · ${escapeHtml(formatTime(job.created_at))}</span>
      </span>
      <span class="status ${escapeHtml(job.status)}">${escapeHtml(statusLabel(job.status))}</span>
      <span class="job-meta">${escapeHtml(job.current_stage || "等待调度")}</span>
    </button>
  `).join("");
  for (const item of elements.jobList.querySelectorAll("[data-job-id]")) {
    item.addEventListener("click", () => selectJob(item.dataset.jobId));
  }
}

function renderDetail(job) {
  elements.detailTitle.textContent = job.cve_id || "漏洞文档任务";
  elements.detailSubtitle.textContent = `${job.id} · ${statusLabel(job.status)}`;
  elements.cancel.disabled = !["queued", "running"].includes(job.status);
  const facts = [
    ["状态", statusLabel(job.status)],
    ["阶段", job.current_stage || "等待调度"],
    ["优先级", job.priority],
    ["LLM Judge", job.enable_llm_judge ? "启用" : "关闭"],
    ["漏洞文档", job.vuln_doc_path ? "已提供" : "-"],
    ["创建时间", formatTime(job.created_at)],
    ["开始时间", formatTime(job.started_at)],
    ["结束时间", formatTime(job.finished_at)],
    ["失败阶段", job.failure_stage || "-"],
    ["失败原因", job.failure_reason || "-"],
  ];
  elements.jobFacts.innerHTML = facts.map(([key, value]) => `
    <dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>
  `).join("");
}

async function selectJob(jobId) {
  state.selectedId = jobId;
  const job = state.jobs.find((item) => item.id === jobId) || await api(`/api/jobs/${jobId}`);
  renderJobs();
  renderDetail(job);
  elements.eventList.innerHTML = '<li class="empty-state">正在加载事件...</li>';
  const [lastEventId] = await Promise.all([
    loadEvents(jobId),
    loadArtifacts(jobId),
  ]);
  startEventStream(jobId, lastEventId);
}

async function loadEvents(jobId) {
  try {
    const events = await api(`/api/jobs/${jobId}/events?after=0`);
    elements.eventList.innerHTML = "";
    events.forEach(renderEvent);
    if (!events.length) {
      elements.eventList.innerHTML = '<li class="empty-state">暂无运行事件</li>';
    }
    return events.length ? events[events.length - 1].id : 0;
  } catch (error) {
    elements.eventList.innerHTML = `<li class="empty-state">${escapeHtml(error.message)}</li>`;
    return 0;
  }
}

function renderEvent(event) {
  const empty = elements.eventList.querySelector(".empty-state");
  if (empty) empty.remove();
  const item = document.createElement("li");
  const payload = event.payload || {};
  const detail = eventSummary(event);
  const status = String(payload.status || event.event_type || "");
  const severity = status.includes("error") || status === "failed"
    ? "error"
    : status.includes("warn")
      ? "warning"
      : "ok";
  item.className = `event ${severity}`;
  item.innerHTML = `
    <span class="event-time">${escapeHtml(formatTime(event.created_at))}</span>
    <span class="event-stage">${escapeHtml(event.stage || event.event_type)}</span>
    <span class="event-message">
      <span class="event-summary">${escapeHtml(detail)}</span>
      ${payload.error ? `<pre class="event-error">${escapeHtml(formatEventValue(payload.error))}</pre>` : ""}
      ${renderEventDetails(event)}
    </span>
  `;
  elements.eventList.append(item);
  elements.eventList.scrollTop = elements.eventList.scrollHeight;
}

function startEventStream(jobId, after = state.lastEventId) {
  if (state.eventSource) state.eventSource.close();
  state.lastEventId = after;
  const query = new URLSearchParams({ after: String(after) });
  if (tokenValue()) query.set("token", tokenValue());
  state.eventSource = new EventSource(`/api/jobs/${jobId}/events/stream?${query}`);
  for (const eventName of ["stage", "job.started", "job.finished", "infrastructure_error"]) {
    state.eventSource.addEventListener(eventName, (event) => {
      try {
        const parsed = JSON.parse(event.data);
        state.lastEventId = Math.max(state.lastEventId, Number(event.lastEventId || parsed.id || 0));
        renderEvent(parsed);
      } catch (_) {
        // Ignore malformed events; the next refresh will reconcile job state.
      }
    });
  }
}

async function loadArtifacts(jobId) {
  try {
    const result = await api(`/api/jobs/${jobId}/artifacts`);
    if (!result.files.length) {
      elements.artifactList.innerHTML = '<p class="empty-state">暂无产物</p>';
      return;
    }
    elements.artifactList.innerHTML = result.files.map((file) => `
      <a class="artifact-link" href="/api/jobs/${encodeURIComponent(jobId)}/artifacts/${file.path.split("/").map(encodeURIComponent).join("/")}${tokenValue() ? `?token=${encodeURIComponent(tokenValue())}` : ""}" target="_blank" rel="noopener">
        <span>${escapeHtml(file.path)}</span>
        <span>${escapeHtml(file.size)} B</span>
      </a>
    `).join("");
  } catch (error) {
    elements.artifactList.innerHTML = `<p class="empty-state">${escapeHtml(error.message)}</p>`;
  }
}

async function createJob(event) {
  event.preventDefault();
  elements.createButton.disabled = true;
  elements.formMessage.textContent = "正在创建...";
  try {
    const cveId = document.querySelector("#cve-id").value.trim();
    const vulnDocFile = document.querySelector("#vuln-doc-file").files[0];
    if (!cveId && !vulnDocFile) {
      throw new Error("请填写 CVE 编号或上传漏洞文档");
    }
    const pocFile = document.querySelector("#poc-file").files[0];
    const pocPaths = [];
    let vulnDocPath = "";
    if (vulnDocFile) {
      const documentData = new FormData();
      documentData.append("file", vulnDocFile);
      const uploadedDocument = await api(
        "/api/uploads/vulnerability-document",
        { method: "POST", body: documentData },
      );
      vulnDocPath = uploadedDocument.path;
    }
    if (pocFile) {
      const formData = new FormData();
      formData.append("file", pocFile);
      const upload = await api("/api/uploads", { method: "POST", body: formData });
      pocPaths.push(upload.path);
    }
    const result = await api("/api/jobs", {
      method: "POST",
      body: JSON.stringify({
        cve_id: cveId,
        poc_paths: pocPaths,
        vuln_doc_path: vulnDocPath,
        enable_llm_judge: document.querySelector("#llm-judge").checked,
        priority: Number(document.querySelector("#priority").value),
      }),
    });
    elements.form.reset();
    elements.formMessage.textContent = "任务已创建";
    await loadJobs();
    await selectJob(result.id);
  } catch (error) {
    elements.formMessage.textContent = error.message;
  } finally {
    elements.createButton.disabled = false;
  }
}

async function cancelSelectedJob() {
  if (!state.selectedId) return;
  elements.cancel.disabled = true;
  try {
    await api(`/api/jobs/${state.selectedId}/cancel`, { method: "POST" });
    await loadJobs();
    await selectJob(state.selectedId);
  } catch (error) {
    elements.formMessage.textContent = error.message;
  }
}

elements.form.addEventListener("submit", createJob);
elements.refreshJobs.addEventListener("click", loadJobs);
elements.cancel.addEventListener("click", cancelSelectedJob);
elements.refreshArtifacts.addEventListener("click", () => {
  if (state.selectedId) loadArtifacts(state.selectedId);
});
elements.clearEvents.addEventListener("click", () => {
  elements.eventList.innerHTML = '<li class="empty-state">已清空显示</li>';
});
elements.token.addEventListener("change", async () => {
  localStorage.setItem("poc2rule-api-token", tokenValue());
  await initialize();
});

elements.token.value = localStorage.getItem("poc2rule-api-token") || "";
initialize();
state.refreshTimer = window.setInterval(async () => {
  await loadJobs();
  if (state.selectedId) {
    const job = state.jobs.find((item) => item.id === state.selectedId);
    if (job) renderDetail(job);
  }
}, 5000);
