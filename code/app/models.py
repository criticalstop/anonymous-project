from __future__ import annotations
from enum import Enum
from typing import Any, Dict
from pydantic import BaseModel, Field, model_validator

class ExploitCandidate(BaseModel):
    cve_id: str
    path: str = ""
    source: str = "exploitdb"


class VulnerabilityReference(BaseModel):
    title: str = ""
    url: str = ""
    source: str = "other"
    snippet: str = ""
    published: str = ""
    relevance_reason: str = ""


class VulnerabilityIntel(BaseModel):
    cve_id: str
    summary: str = ""
    attack_vector: str = ""
    affected_products: list[str] = Field(default_factory=list)
    trigger_conditions: list[str] = Field(default_factory=list)
    network_indicators: list[str] = Field(default_factory=list)
    references: list[VulnerabilityReference] = Field(default_factory=list)
    #raw_search_results: list[dict[str, Any]] = Field(default_factory=list)


class VulnerabilityEvidence(BaseModel):
    cve_id: str
    evidence: dict[str, list[str]] = Field(default_factory=lambda: {
        "github_patch_diff": [],
        "public_poc": [],
        "source_analysis": [],
        "affected_versions": [],
        "cwe": [],
    })
    evidence_urls: dict[str, list[str]] = Field(default_factory=lambda: {
        "github_patch_diff": [],
        "public_poc": [],
        "source_analysis": [],
        "affected_versions": [],
        "cwe": [],
    })
    fetched_sources: list[dict[str, Any]] = Field(default_factory=list)
    raw_search_results: list[dict[str, Any]] = Field(default_factory=list)


class DocumentVulnerabilityOverview(BaseModel):
    summary: str = Field(default="", description="漏洞概述摘要")
    vulnerability_type: str = Field(default="", description="漏洞类型，如路径遍历、命令注入、反序列化、认证绕过等")
    affected_versions: list[str] = Field(default_factory=list, description="受影响的版本范围")
    cwe: list[str] = Field(default_factory=list, description="CWE编号或名称")
    vulnerable_code: list[str] = Field(default_factory=list, description="缺陷代码片段或关键代码分析")
    patch_info: list[str] = Field(default_factory=list, description="Patch/修复信息，包括commit hash、PR链接、patch文件路径等")
    analysis_notes: list[str] = Field(default_factory=list, description="其他漏洞分析备注")


class DocumentServiceEndpoint(BaseModel):
    url: str = Field(default="", description="完整的服务访问URL")
    host: str = Field(default="", description="服务主机地址")
    port: str = Field(default="", description="服务端口")
    protocol: str = Field(default="http", description="协议，如http、https、tcp")
    source: str = Field(default="", description="该端点信息的推断来源，如文档、Docker映射、启动命令、PoC等")


class DocumentEnvironmentSetup(BaseModel):
    environment_type: str = Field(default="", description="环境类型，从`docker镜像,docker-compose,源码编译,二进制安装,包管理器`中选择一种")
    recommended_run_method: str = Field(default="", description="推荐的运行方式说明")
    install_steps: list[str] = Field(default_factory=list, description="安装/构建步骤，源码编译、二进制安装或包管理器命令")
    dependencies: list[str] = Field(default_factory=list, description="依赖包与版本")
    required_config: list[str] = Field(default_factory=list, description="必要的环境配置")
    run_command: str = Field(default="", description="启动/运行命令，可以为空")
    service_endpoints: list[DocumentServiceEndpoint] = Field(default_factory=list, description="服务端点信息，用于后续环境验证和PoC测试")


class DocumentEnvironmentExpectation(BaseModel):
    ports: list[str] = Field(default_factory=list, description="服务暴露的端口")
    startup_checks: list[str] = Field(default_factory=list, description="服务启动后的健康检查方式")
    expected_responses: list[str] = Field(default_factory=list, description="服务正常运行时预期的响应内容")
    interaction_notes: list[str] = Field(default_factory=list, description="与目标环境交互的注意事项")


class DocumentDetectionBoundary(BaseModel):
    should_match: list[str] = Field(default_factory=list, description="规则应聚焦的攻击行为或流量特征")
    should_not_match: list[str] = Field(default_factory=list, description="不应触发告警的良性行为")
    scan_like_negative_behaviors: list[str] = Field(default_factory=list, description="扫描/探测类负向行为")
    normal_negative_behaviors: list[str] = Field(default_factory=list, description="正常业务交互类负向行为")


class VulnerabilityDocumentAnalysis(BaseModel):
    title: str = Field(default="", description="漏洞标题")
    product: str = Field(default="", description="受影响产品名称")
    component: str = Field(default="", description="受影响组件名称")
    overview: DocumentVulnerabilityOverview = Field(default_factory=DocumentVulnerabilityOverview, description="漏洞概述信息")
    environment_setup: DocumentEnvironmentSetup = Field(default_factory=DocumentEnvironmentSetup, description="环境搭建知识")
    environment_expectation: DocumentEnvironmentExpectation = Field(default_factory=DocumentEnvironmentExpectation, description="环境交互预期")
    detection_boundary: DocumentDetectionBoundary = Field(default_factory=DocumentDetectionBoundary, description="规则检测边界")
    cve_style_description: str = Field(default="", description="按 MITRE CVE 描述模板合成的英文漏洞描述，用于下游 RAG few-shot 检索")


class EnvironmentArtifactKind(str, Enum):
    source = "source"
    binary = "binary"
    docker = "docker"
    compose = "compose"
    package = "package"
    manifest = "manifest"
    other = "other"


class EnvironmentArtifactInspection(BaseModel):
    path: str = ""
    kind: str = ""
    file_type: str = ""
    entries: list[str] = Field(default_factory=list)
    excerpt: str = ""
    notes: list[str] = Field(default_factory=list)


class EnvironmentBuildTask(BaseModel):
    label: str = ""
    instruction: str = ""
    working_dir: str = "/app"
    command: str = ""
    expected_result: str = ""


class EnvironmentPlanResult(BaseModel):
    strategy: str = ""
    base_image: str = ""
    working_dir: str = "/app"
    summary: str = ""
    chosen_inputs: list[str] = Field(default_factory=list)
    artifact_inspections: list[EnvironmentArtifactInspection] = Field(default_factory=list)
    build_tasks: list[EnvironmentBuildTask] = Field(default_factory=list)
    dockerfile: str = ""
    compose_yaml: str = ""
    entrypoint_script: str = ""
    notes: list[str] = Field(default_factory=list)


class EnvironmentExecutionStatus(BaseModel):
    success: bool = False
    container_name: str = ""
    image_name: str = ""
    compose_project: str = ""
    docker_logs: str = ""
    docker_inspect: str = ""
    failure_reason: str = ""
    retry_count: int = 0
    notes: list[str] = Field(default_factory=list)


class DockerCommandStatus(str, Enum):
    success = "success"
    tool_rejected = "tool_rejected"
    docker_failed = "docker_failed"
    timeout = "timeout"
    internal_error = "internal_error"


class DockerCommandResult(BaseModel):
    status: DockerCommandStatus = DockerCommandStatus.docker_failed
    reason: str = ""
    command_summary: str = ""
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    timed_out: bool = False


class EnvExecutorTaskStatus(str, Enum):
    pending = "pending"
    success = "success"
    failed = "failed"
    timeout = "timeout"
    need_more_info = "need_more_info"


class EnvExecutorTask(BaseModel):
    task_id: str = ""
    goal: str = Field(default="",description="简要描述任务")
    container_name: str = Field(default="",description="指定目标docker容器")
    image_name: str = Field(default="",description="指定目标docker镜像")
    compose_project: str = Field(default="",description="如果使用docker compose，提供compose文件的路径")
    input_files: list[str] = Field(default_factory=list,description="目标的文件路径")
    workspace_path: str = ""
    timeout_seconds: int = 300
    max_retries: int = 1
    expected_signals: list[str] = Field(default_factory=list,description="提供检查子任务是否完成的方法")
    notes: list[str] = Field(default_factory=list)
    #allowed_actions: list[str] = Field(default_factory=list) #暂时禁用


class EnvExecutorDeps(BaseModel):
    task: EnvExecutorTask
    workspace_path: str
    authorized_image: str = ""
    approved_host_port_bindings: list[HostPortBinding] = Field(default_factory=list)
    retry_count: int = 0


class EnvExecutorTaskResult(BaseModel):
    task_id: str = ""
    status: EnvExecutorTaskStatus = EnvExecutorTaskStatus.pending
    summary: str = ""
    container_name: str = ""
    retry_count: int = 0
    failure_reason: str = ""
    requested_info: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class EnvironmentBuilderResult(BaseModel):
    success: bool = False
    summary: str = ""
    workspace_path: str = ""
    dockerfile_path: str = ""
    compose_path: str = ""
    container_name: str = ""
    image_name: str = ""
    compose_project: str = ""
    interaction_count: int = 0
    executor_history: list[EnvExecutorTaskResult] = Field(default_factory=list)
    judge_history: list[EnvironmentJudgeResult] = Field(default_factory=list)
    judge_result: EnvironmentJudgeResult | None = None
    final_status: EnvExecutorTaskStatus = EnvExecutorTaskStatus.failed
    failure_reason: str = ""
    notes: list[str] = Field(default_factory=list)


class EnvironmentJudgeInput(BaseModel):
    environment_setup: DocumentEnvironmentSetup
    environment_expectation: DocumentEnvironmentExpectation
    victim_container_name: str = ""
    docker_network: str = ""
    workspace_path: str = ""


class EnvironmentJudgeResult(BaseModel):
    status: str = "failed"
    summary: str = ""
    checked_endpoints: list[str] = Field(default_factory=list)
    reachable_endpoints: list[str] = Field(default_factory=list)
    failed_endpoints: list[str] = Field(default_factory=list)
    failure_reason: str = ""
    requested_info: list[str] = Field(default_factory=list)


class HostPortBinding(BaseModel):
    host_ip: str
    host_port: int
    container_port: int
    protocol: str = "tcp"

    @model_validator(mode="after")
    def validate_loopback_binding(self) -> "HostPortBinding":
        if self.host_ip not in {"127.0.0.1", "::1"}:
            raise ValueError("host port bindings must use 127.0.0.1 or ::1")
        if not 1 <= self.host_port <= 65535:
            raise ValueError("host_port must be between 1 and 65535")
        if not 1 <= self.container_port <= 65535:
            raise ValueError("container_port must be between 1 and 65535")
        if self.protocol not in {"tcp", "udp"}:
            raise ValueError("protocol must be tcp or udp")
        return self


class EnvPlanInput(BaseModel):
    environment_setup: DocumentEnvironmentSetup
    environment_expectation: DocumentEnvironmentExpectation
    env_id: str = "default"
    global_interaction_limit: int | None = None
    input_files: list[str] = Field(default_factory=list)
    host_port_publish_reason: str = ""
    approved_host_port_bindings: list[HostPortBinding] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_host_port_approval(self) -> "EnvPlanInput":
        if self.approved_host_port_bindings and not self.host_port_publish_reason.strip():
            raise ValueError("host_port_publish_reason is required for approved host port bindings")
        if self.host_port_publish_reason.strip() and not self.approved_host_port_bindings:
            raise ValueError("approved_host_port_bindings are required with host_port_publish_reason")
        return self


class EnvPlanDeps(BaseModel):
    workspace_path: str
    environment_setup: DocumentEnvironmentSetup
    environment_expectation: DocumentEnvironmentExpectation
    interaction_limit: int | None = None
    interaction_count: int = 0
    executor_history: list[EnvExecutorTaskResult] = Field(default_factory=list)
    judge_attempt_count: int = 0
    judge_history: list[EnvironmentJudgeResult] = Field(default_factory=list)
    victim_container_name: str = ""
    docker_network: str = ""
    host_port_publish_reason: str = ""
    approved_host_port_bindings: list[HostPortBinding] = Field(default_factory=list)


class EnvironmentBuilderInput(BaseModel):
    environment_setup: DocumentEnvironmentSetup
    environment_expectation: DocumentEnvironmentExpectation
    env_id: str = "default"
    global_interaction_limit: int | None = None
    input_files: list[str] = Field(default_factory=list)


class VulnDocParserInput(BaseModel):
    doc_text: str
    poc_source: str
    vuln_id_hint: str = ""
    input_files: list[str] = Field(default_factory=list)


class CVESummary(BaseModel):
    cve_id: str
    description: str
    source: str = "cvelistV5"


class PocVictimMode(str, Enum):
    scaffold = "scaffold"
    mock = "mock"


class PocExecutionPlan(BaseModel):
    example_command: str = ""
    victim_mode: PocVictimMode = PocVictimMode.scaffold
    mock_reason: str = ""
    preconditions: list[str] = Field(default_factory=list)
    patched_source: str = ""
    notes: str = ""
    # --- 协议分类字段(poc_refine 第一职责输出) ---
    should_continue: bool = True
    protocol_class: str = "plaintext_no_interaction"  # plaintext_no_interaction|plaintext_needs_interaction|encrypted_traffic
    needs_interaction: bool = False
    classification_reason: str = ""
    crypto_signals: list[str] = Field(default_factory=list)
    interaction_signals: list[str] = Field(default_factory=list)
    suggested_environment_setup: DocumentEnvironmentSetup = Field(default_factory=DocumentEnvironmentSetup)
    suggested_environment_expectation: DocumentEnvironmentExpectation = Field(default_factory=DocumentEnvironmentExpectation)
    suggested_service_port: int = 8000

    @model_validator(mode="after")
    def check_classification_consistency(self) -> "PocExecutionPlan":
        """Enforce self-consistency between the FIRST-DUTY classification fields.

        The poc_refine prompt makes these fields interdependent; a contradictory
        output (e.g. ``should_continue=false`` with an empty reason, or
        ``encrypted_traffic`` while claiming ``should_continue=true``) is a model
        slip that downstream cannot interpret. Failing here surfaces the error as a
        retryable ValidationError so the model can fill the missing justification.
        """
        if not self.should_continue and not self.classification_reason.strip():
            raise ValueError(
                "should_continue=false requires a non-empty classification_reason "
                "explaining why the PoC cannot proceed"
            )
        if self.protocol_class == "encrypted_traffic":
            if self.should_continue:
                raise ValueError(
                    "protocol_class='encrypted_traffic' requires should_continue=false"
                )
            if not self.crypto_signals:
                raise ValueError(
                    "protocol_class='encrypted_traffic' requires non-empty crypto_signals"
                )
        if self.protocol_class == "plaintext_needs_interaction" and not self.needs_interaction:
            raise ValueError(
                "protocol_class='plaintext_needs_interaction' requires needs_interaction=true"
            )
        if self.protocol_class == "plaintext_no_interaction" and self.needs_interaction:
            raise ValueError(
                "protocol_class='plaintext_no_interaction' requires needs_interaction=false"
            )
        if self.protocol_class == "plaintext_needs_interaction" and self.victim_mode != PocVictimMode.mock:
            raise ValueError(
                "protocol_class='plaintext_needs_interaction' requires victim_mode='mock'"
            )
        if self.victim_mode == PocVictimMode.mock and not self.mock_reason.strip():
            raise ValueError(
                "victim_mode='mock' requires a non-empty mock_reason explaining "
                "which response value or interaction cannot be replaced with scaffold data"
            )
        return self


class PocGenerationResult(BaseModel):
    should_continue: bool = False
    reason: str = ""
    contains_core_logic: bool = False
    detected_format: str = "unsupported"
    generated_python_poc: str = ""


class PocMutationOperator(str, Enum):
    """Deterministic semantic-preserving transformations for positive PoCs."""

    sql_case = "sql_case"
    xss_case = "xss_case"
    windows_case = "windows_case"
    http_percent_encode = "http_percent_encode"
    form_space_encoding = "form_space_encoding"
    query_parameter_reorder = "query_parameter_reorder"
    form_parameter_reorder = "form_parameter_reorder"
    json_key_reorder = "json_key_reorder"
    json_whitespace = "json_whitespace"
    case_whitespace_combined = "case_whitespace_combined"


class CandidateGenerationStatus(str, Enum):
    """Terminal status for one skill-selected candidate generation run."""

    candidate = "candidate"
    no_applicable_candidate = "no_applicable_candidate"


class PocMutationSpec(BaseModel):
    """Runtime contract for a mutation selected by the generation agent.

    The agent decides applicability from the exposed skill descriptions. The
    controller only maps the selected skill to a stable operator contract and
    uses that contract for deterministic capture and judge validation.
    """

    spec_id: str
    operator: PocMutationOperator
    operator_version: str = "v1"
    description: str = ""
    target_location: str = ""
    required_fragments: list[str] = Field(default_factory=list)
    applicability_reason: str = ""


class PocVariantGenerationResult(BaseModel):
    status: CandidateGenerationStatus = CandidateGenerationStatus.candidate
    reason: str = ""
    selected_skill: str = ""
    variant_source: str = ""
    mutation_summary: str = ""
    changed_fragments_before: list[str] = Field(default_factory=list)
    changed_fragments_after: list[str] = Field(default_factory=list)


class PocVariantJudgeResult(BaseModel):
    """Independent review of one generated semantic-equivalent variant."""

    should_accept: bool = False
    reason: str = ""
    diff_assessment: str = ""
    attack_equivalence_assessment: str = ""
    defects: list[str] = Field(default_factory=list)
    repair_request: str = ""
    judge_error: bool = False


class PocVariantFailureOwner(str, Enum):
    poc_variant_gen = "poc_variant_gen"
    poc_variant_judge = "poc_variant_judge"
    replay_environment = "replay_environment"
    rule_gen = "rule_gen"


class PocVariantObservation(BaseModel):
    """Prepared variant plus deterministic generation/execution evidence."""

    spec: PocMutationSpec
    runtime_path: str = ""
    generation_result: PocVariantGenerationResult | None = None
    generation_attempts: int = 0
    compile_result: CompileResult | None = None
    execution_result: ValidationResult | None = None
    victim_capture_result: VictimCaptureResult | None = None
    capture_invariants_passed: bool = False
    judge_result: PocVariantJudgeResult | None = None
    accepted: bool = False
    failure_owner: PocVariantFailureOwner | None = None
    failure_kind: str = ""
    failure_reason: str = ""


class SemanticVariantCaseResult(BaseModel):
    label: str = ""
    spec_id: str = ""
    operator: str = ""
    operator_version: str = ""
    source_path: str = ""
    target_sid: int | None = None
    control_sids: list[int] = Field(default_factory=list)
    variant_sids: list[int] = Field(default_factory=list)
    poc_executed: bool = False
    matched_target_sid: bool = False
    success: bool = False
    failure_owner: PocVariantFailureOwner | None = None
    failure_kind: str = ""
    failure_reason: str = ""
    alert_log_excerpt: str = ""


class SemanticVariantReplaySession(BaseModel):
    """All variants replayed against one unchanged rule-set load."""

    positive_label: str = ""
    target_sid: int | None = None
    control_sids: list[int] = Field(default_factory=list)
    control_succeeded: bool = False
    control_failure_reason: str = ""
    cases: list[SemanticVariantCaseResult] = Field(default_factory=list)
    session_complete: bool = False
    all_variants_passed: bool = False
    failure_reason: str = ""


class PocFailureOwner(str, Enum):
    poc_refine = "poc_refine"
    mock_build = "mock_build"


class PocJudgeResult(BaseModel):
    should_proceed: bool = False
    reason: str = ""
    kept_signals: list[str] = Field(default_factory=list)
    missing_signals: list[str] = Field(default_factory=list)
    failure_owner: PocFailureOwner | None = None
    failure_kind: str = ""
    repair_request: str = ""
    request_sufficient: bool = False
    mock_interaction_ok: bool | None = None


class VictimCaptureResult(BaseModel):
    payload_received: bool = False
    payload_excerpt: str = ""
    stdout: str = ""
    stderr: str = ""
    failure_reason: str = ""


class NegativePocStrategy(str, Enum):
    """Stable IDs defined by the negative-PoC transformation catalog."""

    benign_value_replacement = "benign_value_replacement"
    sink_boundary = "sink_boundary"
    dead_syntax = "dead_syntax"
    vocabulary_interference = "vocabulary_interference"
    scan_probe = "scan_probe"
    method_probe = "method_probe"
    header_only = "header_only"
    auth_state = "auth_state"
    content_type_boundary = "content_type_boundary"


class NegativePocGenerationResult(BaseModel):
    """One agent-selected negative-PoC candidate, or an explicit stop result.

    A negative is application-semantically non-exploitable rather than a
    request stripped of every attack-looking byte. Attack bytes may remain when
    they are moved to a request location that does not reach the positive PoC's
    effective vulnerable sink. ``selected_skill`` identifies the one skill the
    agent loaded for this run; controller code maps it to the stable strategy ID.
    """

    status: CandidateGenerationStatus = CandidateGenerationStatus.candidate
    reason: str = ""
    selected_skill: str = ""
    candidate_source: str = ""
    candidate_note: str = ""


class NegativePocJudgeResult(BaseModel):
    """Per-candidate verdict from the negative-PoC discriminator.

    The discriminator judges each candidate by the request actually captured on
    the wire (``victim_capture_result.payload_excerpt``) and its relationship to
    the positive PoC's effective vulnerable sink. A retained attack-looking
    token is valid when moved to a non-triggering request location; it remains a
    replay when the same effective sink is reached. ``is_passed`` is the
    acceptance verdict; ``failure_reason`` MUST be empty for accepted candidates
    and describe the concrete mutation for rejected ones.
    """

    candidate_label: str = ""
    is_passed: bool = False
    failure_reason: str = ""


class NegativePocCandidateObservation(BaseModel):
    candidate_label: str = ""
    negative_poc_path: str = ""
    # Declared catalog strategy ID; verified against captured wire by the judge.
    strategy: str = ""
    deweaponization_note: str = ""
    compile_result: CompileResult | None = None
    validation_result: ValidationResult | None = None
    victim_capture_result: VictimCaptureResult | None = None


class RuleValidationCaseResult(BaseModel):
    label: str = ""
    kind: str = "positive"
    success: bool = False
    poc_executed: bool = False
    alert_detected: bool = False
    expected_cve_id: str = ""
    own_alert_sids: list[int] = Field(default_factory=list)
    cross_alert_sids: list[int] = Field(default_factory=list)
    matched_rule_cves: list[str] = Field(default_factory=list)
    alert_wait_seconds: float = 0.0
    failure_reason: str = ""
    alert_log_excerpt: str = ""
    note: str = ""
    source_diff: str = ""
    target_sid: int | None = None
    mutation_spec_id: str = ""


class SuricataRuleJudgeResult(BaseModel):
    overall_score: float = 0.0
    generalization_score: float = 0.0
    false_positive_score: float = 0.0
    performance_score: float = 0.0
    passes_threshold: bool = False
    defects: list[str] = Field(default_factory=list)
    feedback: str = ""


class SuricataRuleResult(BaseModel):
    rules: list[str] = Field(default_factory=list)
    rule_rationale: str = ""
    match_features: list[str] = Field(default_factory=list)


class RuleGeneralizationCase(BaseModel):
    """Per-match-group finding from the generalization tool."""

    group_index: int = 0
    sticky: str = ""
    match_keyword: str = ""
    modifiers: list[str] = Field(default_factory=list)
    sticky_blocked: bool = False
    modifier_blocked: bool = False
    keyword_blocked: bool = False


class RuleGeneralizationResult(BaseModel):
    """Result of replaying generalized Suricata rule variants against a PoC."""
    original_rule: str = ""
    per_group: list[RuleGeneralizationCase] = Field(default_factory=list)
    minimal_firing_rule: str = ""
    diagnosis: str = ""


class CompileResult(BaseModel):
    success: bool
    stdout: str = ""
    stderr: str = ""


class RuleValidationSnapshot(BaseModel):
    iteration: int = 0
    rule_text: str = ""
    rule_sha256: str = ""
    expected_cve_id: str = ""
    validation_cases: list[RuleValidationCaseResult] = Field(default_factory=list)
    semantic_variant_sessions: list[SemanticVariantReplaySession] = Field(default_factory=list)
    compile_result: CompileResult | None = None
    environment_fingerprint: dict[str, Any] = Field(default_factory=dict)


class ValidationResult(BaseModel):
    success: bool
    poc_executed: bool = False
    alert_detected: bool = False
    alert_sids: list[int] = Field(default_factory=list)
    expected_cve_id: str = ""
    own_alert_sids: list[int] = Field(default_factory=list)
    cross_alert_sids: list[int] = Field(default_factory=list)
    matched_rule_cves: list[str] = Field(default_factory=list)
    alert_wait_seconds: float = 0.0
    stdout: str = ""
    stderr: str = ""
    alert_log_excerpt: str = ""
    missing_dependencies: list[str] = Field(default_factory=list)
    failure_reason: str = ""
    container_name: str = ""

class PreparedPoc(BaseModel):
    label: str = ""
    path: str = ""
    runtime_path: str = ""
    approved_command: str = ""
    effective_command: str = ""
    negative_candidates: list[NegativePocCandidateObservation] = Field(default_factory=list)
    semantic_variants: list[PocVariantObservation] = Field(default_factory=list)
    semantic_variant_preparation_complete: bool = True
    semantic_variant_preparation_failure: str = ""
    execution_plan: PocExecutionPlan
    compile_result: CompileResult | None = None
    validation_result: ValidationResult | None = None
    victim_capture_result: VictimCaptureResult | None = None
    poc_judge_result: PocJudgeResult | None = None
    #negative_compile_result: list[CompileResult] | None = None
    #negative_validation_result: list[ValidationResult] | None = None
    #negative_victim_capture_result: list[VictimCaptureResult] | None = None
    #negative_judge_result: list[NegativePocJudgeResult] | None = None


class WorkflowState(BaseModel):
    cve_id: str
    cve_summary: CVESummary | None = None
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None
    vulnerability_intel: VulnerabilityIntel | None = None
    generated_poc_results: list[PocGenerationResult] = Field(default_factory=list)
    poc_candidates: list[ExploitCandidate] = Field(default_factory=list)
    prepared_pocs: list[PreparedPoc] = Field(default_factory=list)
    suricata_rule: SuricataRuleResult | None = None
    rule_judge_result: SuricataRuleJudgeResult | None = None
    rule_compile_result: CompileResult | None = None
    rule_validation_cases: list[RuleValidationCaseResult] = Field(default_factory=list)
    rule_validation_snapshots: list[RuleValidationSnapshot] = Field(default_factory=list)
    semantic_variant_sessions: list[SemanticVariantReplaySession] = Field(default_factory=list)
    validated_rule_sha256: str = ""
    iteration_count: int = 0
    history: list[dict[str, Any]] = Field(default_factory=list)
    victim_port: int = 8000
    mock_env_result: MockEnvResult | None = None


# ---------------------------------------------------------------------------
# Mock 环境子系统
# ---------------------------------------------------------------------------


class MockStubKind(str, Enum):
    http_server = "http_server"
    tcp_socket = "tcp_socket"
    udp_socket = "udp_socket"


class MockStubSpec(BaseModel):
    kind: MockStubKind = MockStubKind.http_server
    listen_port: int = 8000
    server_source: str = ""
    startup_command: list[str] = Field(default_factory=list)
    expected_banner: str = ""
    interaction_script: str = ""


class MockEnvInput(BaseModel):
    cve_id: str
    cve_description: str
    poc_source: str
    poc_label: str
    required_service_port: int = 8000
    # vulnerability_intel: VulnerabilityIntel | None = None  # websearch MCP 未接入主流程,暂禁用
    interaction_timeout_seconds: int = 180
    max_iterations: int = 3
    suggested_environment_setup: DocumentEnvironmentSetup = Field(default_factory=DocumentEnvironmentSetup)
    suggested_environment_expectation: DocumentEnvironmentExpectation = Field(default_factory=DocumentEnvironmentExpectation)
    vulnerability_document: VulnerabilityDocumentAnalysis | None = None
    repair_feedback: str = ""
    repair_context: dict[str, Any] = Field(default_factory=dict)


class MockEnvResult(BaseModel):
    success: bool = False
    container_name: str = "poc2rule-victim"
    image_name: str = "python:3.11-slim"
    listen_port: int = 8000
    stub_kind: MockStubKind = MockStubKind.http_server
    plan_history: list[dict[str, Any]] = Field(default_factory=list)
    judge_history: list[dict[str, Any]] = Field(default_factory=list)
    failure_reason: str = ""
    notes: list[str] = Field(default_factory=list)


class MockEnvDeps(BaseModel):
    workspace_path: str
    container_name: str = "poc2rule-victim"
    network_name: str = "poc2rule-net"
    listen_port: int = 8000
    interaction_count: int = 0
    judge_attempt_count: int = 0
    plan_history: list[dict[str, Any]] = Field(default_factory=list)
    judge_history: list[dict[str, Any]] = Field(default_factory=list)
    cve_description: str
    poc_source: str = ""
    poc_label: str = ""
    stub_kind: MockStubKind = MockStubKind.http_server
    expected_banner: str = ""
    interaction_script: str = ""
    interaction_limit: int | None = None
    interaction_timeout_seconds: int = 180
    repair_feedback: str = ""
    repair_context: dict[str, Any] = Field(default_factory=dict)


class MockJudgeInput(BaseModel):
    cve_description: str
    poc_source: str = ""
    poc_label: str = ""
    victim_container_name: str = "poc2rule-victim"
    docker_network: str = "poc2rule-net"
    listen_port: int = 8000
    stub_kind: MockStubKind = MockStubKind.http_server
    expected_banner: str = ""
    interaction_script: str = ""
    workspace_path: str = ""
    per_step_timeout_seconds: int = 30
    judge_attempt_max: int = 2


class MockJudgeResult(BaseModel):
    status: str = "failed"  # success|failed|need_more_info
    summary: str = ""
    l4_ok: bool = False
    l7_ok: bool = False
    smoke_ok: bool = False
    failed_step: str = ""
    failure_reason: str = ""
    request_fix: str = ""
