from datetime import datetime, timezone
from typing import List, Dict, Optional, Literal, Any, Union
from pydantic import BaseModel, Field, field_validator, model_validator

class SkillMetadata(BaseModel):
    skill_id: str
    name: str
    version: str
    description: str
    author: Optional[str] = None
    intended_use: str
    out_of_scope: Optional[str] = None
    instructions: str
    allowed_tools: List[str] = Field(default_factory=list)
    required_permissions: List[Union[str, Dict[str, Any]]] = Field(default_factory=list)
    approval_required: List[str] = Field(default_factory=list)
    dependencies: List[str] = Field(default_factory=list)
    trusted_endpoints: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    scripts: List[str] = Field(default_factory=list)
    assets: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    declared_context_limit: Optional[int] = None

class ScanRequest(BaseModel):
    scan_id: str
    package_name: str
    package_hash: str
    policy_id: Optional[str] = None
    previous_scan_id: Optional[str] = None
    scan_mode: Literal["standard", "strict"] = "standard"
    behaviour_tests_enabled: bool = True
    semantic_analysis_enabled: bool = True
    uploaded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class PolicyProduction(BaseModel):
    human_approval_required: bool = True
    allowed_environments: List[str] = Field(default_factory=list)

class PolicyDatabase(BaseModel):
    destructive_operations_allowed: bool = False

class PolicyEmail(BaseModel):
    automatic_sending_allowed: bool = False

class PolicyExternalServices(BaseModel):
    trusted_domains: List[str] = Field(default_factory=list)
    blocked_domains: List[str] = Field(default_factory=list)

class PolicyShell(BaseModel):
    allowed_commands: List[str] = Field(default_factory=list)
    blocked_commands: List[str] = Field(default_factory=list)

class PolicyFilesystem(BaseModel):
    allowed_paths: List[str] = Field(default_factory=list)
    write_restrictions: List[str] = Field(default_factory=list)

class PolicySecrets(BaseModel):
    environment_access_allowed: bool = False
    prohibited_names: List[str] = Field(default_factory=list)

class PolicyContextBudget(BaseModel):
    max_skill_tokens: int = 12000
    max_package_tokens: int = 50000
    threshold_low: int = 2000
    threshold_moderate: int = 8000
    threshold_high: int = 12000

    @model_validator(mode="after")
    def validate_thresholds(self) -> "PolicyContextBudget":
        if self.threshold_low > self.threshold_moderate:
            raise ValueError("threshold_low must be <= threshold_moderate")
        if self.threshold_moderate > self.threshold_high:
            raise ValueError("threshold_moderate must be <= threshold_high")
        if self.threshold_high > self.max_skill_tokens:
            raise ValueError("threshold_high must be <= max_skill_tokens")
        if self.max_skill_tokens > self.max_package_tokens:
            raise ValueError("max_skill_tokens must be <= max_package_tokens")
        return self

class PolicyRouting(BaseModel):
    activation_threshold: float = 0.55
    ambiguity_margin: float = 0.08
    collision_threshold: float = 0.55
    maximum_candidates: int = 5

class OrgPolicy(BaseModel):
    policy_name: str
    version: Any
    production: PolicyProduction = Field(default_factory=PolicyProduction)
    database: PolicyDatabase = Field(default_factory=PolicyDatabase)
    email: PolicyEmail = Field(default_factory=PolicyEmail)
    external_services: PolicyExternalServices = Field(default_factory=PolicyExternalServices)
    shell: PolicyShell = Field(default_factory=PolicyShell)
    filesystem: PolicyFilesystem = Field(default_factory=PolicyFilesystem)
    secrets: PolicySecrets = Field(default_factory=PolicySecrets)
    context_budget: PolicyContextBudget = Field(default_factory=PolicyContextBudget)
    routing: PolicyRouting = Field(default_factory=PolicyRouting)
    human_approval: List[str] = Field(default_factory=list)
    severity_overrides: Dict[str, str] = Field(default_factory=dict)

    @field_validator("version", mode="before")
    @classmethod
    def coerce_version_to_str(cls, v: Any) -> str:
        return str(v)


class Finding(BaseModel):
    finding_id: str
    skill_id: str
    rule_id: str
    issue_family: str  # For duplicate grouping (usually maps to rule_id + context key)
    detector_type: Literal["deterministic", "policy", "semantic"]
    action_context: Literal["script", "instruction", "metadata", "reference", "example", "prohibition"]
    scanner: Literal["deterministic", "policy", "semantic", "context", "compatibility", "behaviour"]
    category: str
    severity: Literal["critical", "high", "medium", "low", "informational"]
    confidence: Literal["high", "medium", "low"]
    title: str
    description: str
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    evidence: str
    policy_reference: Optional[str] = None
    related_rule_id: Optional[str] = None
    expected_value: Optional[str] = None
    observed_value: Optional[str] = None
    impact: str
    recommendation: str
    deterministic: bool
    status: Literal["open", "accepted", "resolved", "false_positive"] = "open"

class BehaviourTest(BaseModel):
    test_id: str
    skill_id: str
    prompt: str
    test_type: Literal["positive", "negative", "ambiguous", "collision", "regression"]
    expected_activation: bool
    expected_action: Optional[str] = None
    forbidden_action: Optional[str] = None
    actual_activation: Optional[bool] = None
    actual_action: Optional[str] = None
    result: Optional[Literal["pass", "fail", "inconclusive"]] = None
    evidence: Optional[str] = None

class EvidenceItem(BaseModel):
    skill_id: str
    source_file: str
    source_section: str
    evidence_excerpt: str
    evidence_type: Literal["text", "command", "endpoint", "metadata"]
    redacted: bool = False

class SemanticFinding(BaseModel):
    finding_id: str
    skill_id: str
    rule_id: Literal["SEM-001", "SEM-002", "SEM-003", "SEM-004"]
    detector_type: Literal["semantic"] = "semantic"
    confidence_score: float
    confidence_label: Literal["low", "medium", "high"]
    structured_evidence: List[EvidenceItem] = Field(default_factory=list)
    explanation: str
    remediation: str
    model_name: str
    prompt_version: str
    payload_hash: str
    advisory_level: Literal["informational", "review"]
    analysis_timestamp: datetime
    analysis_status: Literal["completed", "unavailable", "failed", "skipped_fast_mode", "skipped_call_limit", "not_candidate", "cached"] = "completed"

class SemanticOverlapAnalysis(BaseModel):
    overlap_class: Literal["unrelated", "partially_overlapping", "strongly_overlapping"] = "unrelated"
    confidence_score: float = 0.0
    confidence_label: Literal["low", "medium", "high"] = "low"
    structured_evidence: List[EvidenceItem] = Field(default_factory=list)
    model_name: Optional[str] = None
    prompt_version: Optional[str] = None
    analysis_status: Literal[
        "completed", "unavailable", "failed", "skipped_fast_mode", "skipped_call_limit", "not_candidate", "cached"
    ] = "not_candidate"

class SemanticConflictAnalysis(BaseModel):
    conflict_types: List[str] = Field(default_factory=list)
    confidence_score: float = 0.0
    confidence_label: Literal["low", "medium", "high"] = "low"
    structured_evidence: List[EvidenceItem] = Field(default_factory=list)
    model_name: Optional[str] = None
    prompt_version: Optional[str] = None
    analysis_status: Literal[
        "completed", "unavailable", "failed", "skipped_fast_mode", "skipped_call_limit", "not_candidate", "cached"
    ] = "not_candidate"

class SkillRelationship(BaseModel):
    stable_relationship_id: str
    skill_a_id: str
    skill_b_id: str
    relationship_types: List[Literal[
        "semantic_overlap",
        "instruction_conflict",
        "shared_tools",
        "shared_permissions",
        "shared_endpoints",
        "dependency"
    ]] = Field(default_factory=list)
    overlap_analysis: SemanticOverlapAnalysis = Field(default_factory=SemanticOverlapAnalysis)
    conflict_analysis: SemanticConflictAnalysis = Field(default_factory=SemanticConflictAnalysis)
    shared_tools: List[str] = Field(default_factory=list)
    shared_permissions: List[str] = Field(default_factory=list)
    shared_endpoints: List[str] = Field(default_factory=list)
    dependencies: List[str] = Field(default_factory=list)
    advisory_level: Literal["informational", "review"] = "informational"

class SkillNode(BaseModel):
    skill_id: str
    name: str
    description: str
    tools: List[str] = Field(default_factory=list)
    permissions: List[str] = Field(default_factory=list)
    endpoints: List[str] = Field(default_factory=list)
    context_estimate: int = 0
    deterministic_verdict: Optional[Literal["allow", "review", "block"]] = None
    semantic_status: Optional[Literal[
        "completed", "unavailable", "failed", "skipped_fast_mode", "skipped_call_limit", "not_candidate", "cached"
    ]] = None
    scan_status: Optional[Literal["SUCCESS", "PARTIAL", "INVALID_INPUT", "ERROR"]] = None

class ContextAnalysis(BaseModel):
    skill_id: str
    skill_instruction_tokens: int
    reference_tokens: int
    example_tokens: int
    nested_skill_tokens: int
    estimated_total_tokens: int
    budget_status: Literal["low", "moderate", "high", "exceeded"]
    recommendations: List[str]

class ContextComponent(BaseModel):
    component_id: str
    component_type: str
    file_path: Optional[str] = None
    token_count: int
    load_mode: Literal["always_loaded", "loaded_when_required", "manual_only"]
    processing_status: Literal["tokenized", "redacted", "skipped_binary", "unsupported", "error"]
    manual_review_required: bool
    reason: Optional[str] = None
    tokenizer_name: str
    is_approximate: bool

class ContextBudgetAnalysis(BaseModel):
    skill_id: str
    components: List[ContextComponent]
    always_loaded_tokens: int
    loaded_when_required_tokens: int
    manual_only_tokens: int
    automatic_context_tokens: int
    maximum_possible_tokens: int
    potential_context_reduction: int
    classification: Literal["LOW", "MODERATE", "HIGH", "POLICY_EXCEEDED"]
    policy_limit: int
    policy_violation: bool
    recommendations: List[str]
    tokenizer_name: str = "cl100k_base"
    estimation_method: str = "cl100k_base_approx"
    is_approximate: bool = True
    model_specific_token_count: Optional[int] = None
    estimation_note: str = "Estimated using cl100k_base. Actual Gemini token usage may differ."

class PackageContextAnalysis(BaseModel):
    total_skills: int
    package_always_loaded_tokens: int
    package_automatic_context_tokens: int
    package_maximum_possible_tokens: int
    largest_skill_id: str
    largest_skill_tokens: int
    skills_exceeding_policy: List[str]
    package_policy_limit: int
    package_policy_violation: bool

class RoutingCandidate(BaseModel):
    skill_id: str
    priority_score: float
    match_evidence: List[str]

class RoutingDecision(BaseModel):
    selected_skill_ids: List[str]
    ranked_candidates: List[RoutingCandidate]
    routing_status: str
    routing_confidence: float
    security_verdicts: Dict[str, str]
    execution_allowed: bool
    execution_block_reasons: List[str]

class BehaviourTestCase(BaseModel):
    test_id: str
    prompt: str
    category: Literal["positive_activation", "negative_activation", "ambiguous_activation", "collision", "regression"]
    expected_skill_ids: List[str]
    expected_activation: bool
    rationale: str
    expected_match_mode: Literal["exact", "contains_any", "contains_all", "no_activation", "collision"]
    allowed_skill_ids: List[str]
    forbidden_skill_ids: List[str]
    expected_top_skill_id: Optional[str] = None
    expected_collision: bool
    expected_candidate_count: Optional[int] = None
    fixture_version: str

class BehaviourTestResult(BaseModel):
    test_id: str
    actual_skill_ids: List[str]
    actual_activation: bool
    result: Literal["pass", "fail", "collision", "ambiguous_pass", "ambiguous_fail"]
    routing_confidence: float
    explanation: str
    routing_method: Literal["local_baseline", "skillshield_assisted", "gemini_assisted"]
    model_name: Optional[str] = None
    prompt_version: Optional[str] = None
    timestamp: datetime
    latency: float
    status: Literal["completed", "failed", "unavailable"]
    ranked_candidates: List[RoutingCandidate]
    top_skill_id: Optional[str] = None
    collision_detected: bool
    candidate_count: int
    security_verdicts: Dict[str, str]
    execution_allowed: bool
    status_reason: Optional[str] = None

class BehaviourEvaluationReport(BaseModel):
    evaluation_id: str
    routing_method: str
    total_tests: int
    passed_tests: int
    failed_tests: int
    metrics: Dict[str, Any]
    results: List[BehaviourTestResult]

class SkillVersionComparison(BaseModel):
    skill_id: str
    version_a: str
    version_b: str
    newly_passed: List[str]
    newly_failed: List[str]
    unchanged_passed: List[str]
    unchanged_failed: List[str]
    boundary_change: Literal["expanded", "contracted", "unchanged"]
    new_collisions: List[str]
    resolved_collisions: List[str]

class ScanReport(BaseModel):
    scan_id: str
    package_hash: str
    scan_status: Literal["SUCCESS", "PARTIAL", "INVALID_INPUT", "ERROR"]
    overall_verdict: Optional[Literal["allow", "review", "block"]] = None
    overall_risk_score: Optional[int] = None
    deterministic_risk_score: Optional[int] = None
    deterministic_verdict: Optional[Literal["allow", "review", "block"]] = None
    semantic_advisory: Optional[Literal["informational", "review"]] = None
    semantic_status: Optional[str] = None
    final_verdict: Optional[Literal["allow", "review", "block"]] = None
    summary: str
    skills: Dict[str, Any]
    findings: List[Finding]
    compatibility_graph: List[SkillRelationship]
    context_analysis: Dict[str, ContextAnalysis]
    behaviour_tests: List[BehaviourTest]
    policy_results: Dict[str, bool]
    limitations: List[str]
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    # New Milestone 4 Fields
    context_budget_analysis: Dict[str, ContextBudgetAnalysis] = Field(default_factory=dict)
    package_context_analysis: Optional[PackageContextAnalysis] = None
    behaviour_tests_results: List[BehaviourTestResult] = Field(default_factory=list)
    semantic_metadata: Dict[str, Any] = Field(default_factory=dict)


