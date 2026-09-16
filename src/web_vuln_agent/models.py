"""Core domain models shared across analysis, harness, sandbox, and reporting."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class VulnType(StrEnum):
    IDOR = "idor"
    AUTHZ_BYPASS = "authz_bypass"
    SQLI = "sqli"
    NOSQLI = "nosqli"
    SSRF = "ssrf"
    PATH_TRAVERSAL = "path_traversal"
    CMD_INJECTION = "cmd_injection"
    SSTI = "ssti"
    DESERIALIZATION = "deserialization"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    REJECTED = "rejected"


class Stage(StrEnum):
    RECON = "recon"
    STATIC_AUDIT = "static_audit"
    DYNAMIC_VERIFY = "dynamic_verify"
    PATCH_AND_REGRESS = "patch_and_regress"
    COMPLETED = "completed"
    FAILED = "failed"


class BadCaseCategory(StrEnum):
    E1_SLICE_MISS = "E1_SLICE_MISS"
    E2_ENV_BOOT_FAIL = "E2_ENV_BOOT_FAIL"
    E3_EXPLOIT_LOOP = "E3_EXPLOIT_LOOP"
    E4_FALSE_POSITIVE = "E4_FALSE_POSITIVE"
    E5_PATCH_REGRESSION = "E5_PATCH_REGRESSION"


class SinkHit(BaseModel):
    category: str
    expression: str
    file_path: str
    line: int
    function_name: str = ""
    is_parameterized: bool = False
    tainted: bool = False


class TaintFlow(BaseModel):
    source: str
    sink_category: str
    sink_expression: str
    file_path: str
    line: int
    function_name: str = ""
    path_vars: list[str] = Field(default_factory=list)


class RouteInfo(BaseModel):
    method: str
    path: str
    handler_name: str
    file_path: str
    start_line: int
    end_line: int
    framework: str = "flask"
    language: str = "python"
    auth_decorators: list[str] = Field(default_factory=list)
    parameters: list[str] = Field(default_factory=list)


class CallSlice(BaseModel):
    route: RouteInfo
    chain: list[str] = Field(default_factory=list)
    sinks: list[SinkHit] = Field(default_factory=list)
    taint_flows: list[TaintFlow] = Field(default_factory=list)
    code_bundle: str = ""
    estimated_tokens: int = 0
    has_auth: bool = False
    files_included: list[str] = Field(default_factory=list)


class CandidateTarget(BaseModel):
    target_id: str
    route: RouteInfo
    risk_score: float = 0.0
    suspected_vuln_types: list[VulnType] = Field(default_factory=list)
    sinks: list[SinkHit] = Field(default_factory=list)
    has_auth: bool = False
    audited: bool = False


class VulnHypothesis(BaseModel):
    hypothesis_id: str
    target_id: str
    vuln_type: VulnType
    severity: Severity = Severity.HIGH
    title: str
    summary: str
    file_path: str
    line: int
    trigger_path: str
    preconditions: list[str] = Field(default_factory=list)
    exploit_plan: str = ""
    poc_requests: list[dict[str, Any]] = Field(default_factory=list)
    status: Confidence = Confidence.SUSPECTED
    rejection_reason: str = ""


class OracleResult(BaseModel):
    confirmed: bool
    oracle_type: str
    evidence: str = ""
    status_code: int | None = None
    matched_canary: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


class PatchResult(BaseModel):
    applied: bool = False
    diff: str = ""
    files_changed: list[str] = Field(default_factory=list)
    poc_blocked: bool = False
    tests_passed: bool = False
    regression_output: str = ""


class ConfirmedVuln(BaseModel):
    vuln_id: str
    hypothesis: VulnHypothesis
    oracle: OracleResult
    poc_steps: list[dict[str, Any]] = Field(default_factory=list)
    patch: PatchResult | None = None
    confidence: Confidence = Confidence.CONFIRMED


class TaskState(BaseModel):
    run_id: str
    repo_path: str
    mode: str = "full"
    stage: Stage = Stage.RECON
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    base_ref: str | None = None
    head_ref: str | None = None
    candidates: list[CandidateTarget] = Field(default_factory=list)
    hypotheses: list[VulnHypothesis] = Field(default_factory=list)
    confirmed_vulns: list[ConfirmedVuln] = Field(default_factory=list)
    rejected_hypotheses: list[VulnHypothesis] = Field(default_factory=list)
    notes_path: str | None = None
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)

    def touch(self) -> None:
        self.updated_at = datetime.now(UTC)
