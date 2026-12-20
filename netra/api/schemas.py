"""Strict Pydantic v2 HTTP request and sanitized response DTOs for the FastAPI layer."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from netra.audit import Event, Reason
from netra.config import Contract
from netra.core.orchestrator import OrchestrationResult
from netra.monitoring import SchedulerStatus
from netra.schemas import (
    ApprovalStatus,
    AuditEventRecord,
    BaselineSnapshot,
    DeviceRecord,
    FullDecision,
    HypothesisRecord,
    LifecycleState,
    ModelEvaluationRecord,
    NetworkObservation,
    ProviderUsageRecord,
    RiskLevel,
    Severity,
    TopologyGraph,
)
from netra.simulations import Scenario
from netra.tools.contracts import ToolResult


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Objective(Body):
    objective: str = Field(min_length=1, max_length=500)

    @field_validator("objective")
    @classmethod
    def bounded(cls, text: str) -> str:
        if not text.strip() or len(text.encode()) > 500:
            raise ValueError("Invalid objective")
        return text


class Simulate(Body):
    scenario: str

    @field_validator("scenario")
    @classmethod
    def known(cls, name: str) -> str:
        return Scenario(name).value


class Feedback(Body):
    resolved: bool
    confirmed_root_cause: str | None = Field(default=None, max_length=512)
    solution_applied: str | None = Field(default=None, max_length=512)
    notes: str | None = Field(default=None, max_length=1024)


class ApprovalCreateBody(Body):
    action: str = Field(min_length=1, max_length=128)
    risk_level: Literal["active_read_only", "restricted"]
    target_scope: str = Field(min_length=1, max_length=253)
    investigation_id: UUID | None = None
    ttl_seconds: int = Field(default=600, ge=30, le=3600)


class ApprovalDecisionBody(Body):
    approved: bool


class MonitorControlBody(Body):
    action: Literal["start", "pause", "resume", "stop", "tick"]


class EmergencyStopBody(Body):
    active: bool


class AutonomousInvestigationResponse(Contract):
    investigation_id: UUID
    correlation_id: UUID
    state: LifecycleState
    intent: str
    engine: str
    results: tuple[ToolResult, ...] = ()
    decision: FullDecision | None = None
    report_markdown: str | None = None
    topology: TopologyGraph | None = None
    simulated: bool = False

    @classmethod
    def from_orchestration(cls, result: OrchestrationResult) -> "AutonomousInvestigationResponse":
        return cls(
            investigation_id=result.investigation_id,
            correlation_id=result.correlation_id,
            state=result.state,
            intent=result.route.intent.value,
            engine=result.route.engine,
            results=result.results,
            decision=result.decision,
            report_markdown=result.report.markdown_summary if result.report else None,
            topology=result.topology,
            simulated=result.simulated,
        )


class ObservationsBundleResponse(Contract):
    observations: tuple[NetworkObservation, ...] = ()
    baselines: tuple[BaselineSnapshot, ...] = ()


class MonitoringOverviewResponse(Contract):
    scheduler: SchedulerStatus
    dns_authorized: bool
    service_authorized: bool
    allowed_hosts_count: int
    allowed_subnets_count: int
    allow_active_discovery: bool
    allow_packet_capture: bool
    min_alert_severity: str
    suppress_duplicates: bool
    telegram_enabled: bool
    emergency_stopped: bool


class InvestigationDetailResponse(Contract):
    id: UUID
    state: LifecycleState
    intent: str
    iteration: int
    escalated_to_user: bool
    simulated: bool
    created_at: AwareDatetime
    updated_at: AwareDatetime
    decision: FullDecision | None = None
    hypotheses: tuple[HypothesisRecord, ...] = ()
    evidence_count: int
    resolved: bool | None = None


class ApprovalResponse(Contract):
    id: UUID
    investigation_id: UUID | None = None
    action: str
    risk_level: RiskLevel
    target_scope: str
    status: ApprovalStatus
    requested_at: AwareDatetime
    expires_at: AwareDatetime
    decided_at: AwareDatetime | None = None


class AuditResponse(Contract):
    id: UUID
    timestamp: datetime
    event: Event
    reason: Reason | None = None
    component: str
    investigation_id: UUID | None = None

    @classmethod
    def from_record(cls, rec: AuditEventRecord) -> "AuditResponse":
        return cls(
            id=rec.id,
            timestamp=rec.timestamp,
            event=rec.event,
            reason=rec.reason,
            component=rec.component,
            investigation_id=rec.investigation_id,
        )


class ModelsCatalogResponse(Contract):
    providers: dict[str, list[dict[str, object]]]
    evaluations: tuple[ModelEvaluationRecord, ...] = ()
    usage: tuple[ProviderUsageRecord, ...] = ()


class TopologyResponse(Contract):
    devices: tuple[DeviceRecord, ...] = ()
    topology: TopologyGraph
    simulated: bool = False


class IncidentListItem(Contract):
    id: UUID
    title: str
    severity: Severity
    status: str
    root_cause_summary: str | None = None
    opened_at: AwareDatetime
    resolved_at: AwareDatetime | None = None
    simulated: bool = False
