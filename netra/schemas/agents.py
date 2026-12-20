"""Multi-agent communication, planning, hypothesis, and decision schemas."""

from datetime import UTC, datetime
from enum import StrEnum, auto
from typing import Literal
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.config import Contract
from netra.schemas.common import Severity, VerificationStatus


class AgentRole(StrEnum):
    SUPERVISOR = auto()
    PLANNER = auto()
    DISCOVERY = auto()
    CONNECTIVITY = auto()
    DNS = auto()
    PERFORMANCE = auto()
    TRAFFIC = auto()
    SECURITY = auto()
    KNOWLEDGE = auto()
    ROOT_CAUSE = auto()
    VERIFIER = auto()
    REPORTER = auto()


class MessageType(StrEnum):
    TASK_REQUEST = auto()
    TASK_RESULT = auto()
    EVIDENCE_UPDATE = auto()
    REPLAN_REQUEST = auto()
    VERIFICATION_RESULT = auto()
    APPROVAL_REQUEST = auto()
    ESCALATION = auto()


class AgentMessage(Contract):
    """Bounded structured communication envelope passed between agents."""

    message_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    correlation_id: UUID
    sender: AgentRole
    recipient: AgentRole
    message_type: MessageType
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    task_id: UUID | None = None
    payload: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    evidence_ids: tuple[UUID, ...] = ()
    status: Literal["pending", "ok", "failed", "denied", "cancelled"] = "ok"
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class PlanStep(Contract):
    task_id: UUID = Field(default_factory=uuid4)
    tool_name: str = Field(min_length=1, max_length=64)
    priority: int = Field(default=1, ge=1, le=100)
    depends_on: tuple[UUID, ...] = ()
    expected_evidence: str = Field(min_length=1, max_length=256)
    target_ref: str | None = Field(default=None, max_length=253, repr=False)


class StructuredPlan(Contract):
    investigation_id: UUID
    intent: str = Field(min_length=1, max_length=64)
    iteration: int = Field(default=1, ge=1, le=12)
    steps: tuple[PlanStep, ...] = ()


class HypothesisRecord(Contract):
    explanation: str = Field(min_length=1, max_length=512)
    alternative: str = Field(min_length=1, max_length=512)
    supporting_ids: tuple[UUID, ...] = ()
    contradicting_ids: tuple[UUID, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_type: Literal["heuristic", "calibrated"] = "heuristic"
    action: str = Field(min_length=1, max_length=512)


class FullDecision(Contract):
    """Complete Layer 6 decision structure aligned with the NETRA specification."""

    incident_summary: str = Field(min_length=1, max_length=512)
    observed_symptoms: tuple[str, ...] = ()
    confirmed_facts: tuple[str, ...] = ()
    suspected_root_causes: tuple[HypothesisRecord, ...] = ()
    alternative_explanations: tuple[str, ...] = ()
    supporting_evidence_ids: tuple[UUID, ...] = ()
    contradicting_evidence: tuple[UUID, ...] = ()
    confidence_estimate: float = Field(ge=0.0, le=1.0)
    severity: Severity
    recommended_actions: tuple[str, ...] = ()
    missing_information: tuple[str, ...] = ()
    verification_status: VerificationStatus
    human_approval_required: bool = False
