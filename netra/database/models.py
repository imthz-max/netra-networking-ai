"""SQLAlchemy 2.0 ORM definitions: 18 core NETRA domain tables plus memory auxiliary tables."""

from datetime import UTC, datetime
from decimal import Decimal
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utc_now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Primary declarative base containing the 18 specified relational NETRA tables."""


class MemoryBase(DeclarativeBase):
    """Auxiliary semantic/procedural tables stored alongside the 18 core relational tables."""

    metadata = MetaData()


class NetworkDeviceRow(Base):
    __tablename__ = "network_devices"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    mac_address: Mapped[str | None] = mapped_column(String(32), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(253), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    authorized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reachable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    metadata_json: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)

    interfaces: Mapped[list["NetworkInterfaceRow"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )


class NetworkInterfaceRow(Base):
    __tablename__ = "network_interfaces"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    device_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("network_devices.id", ondelete="SET NULL"), index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_up: Mapped[bool] = mapped_column(Boolean, nullable=False)
    speed_mbps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mtu: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bytes_sent: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_received: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errors_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errors_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    drops_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    drops_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    device: Mapped[NetworkDeviceRow | None] = relationship(back_populates="interfaces")


class NetworkLinkRow(Base):
    __tablename__ = "network_links"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    source_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("network_devices.id", ondelete="CASCADE"), index=True
    )
    target_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("network_devices.id", ondelete="CASCADE"), index=True
    )
    link_type: Mapped[str] = mapped_column(String(32), nullable=False)
    link_source: Mapped[str] = mapped_column(String(16), nullable=False)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence_records.id", ondelete="SET NULL"), index=True
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class NetworkObservationRow(Base):
    __tablename__ = "network_observations"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), index=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    values_json: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class MonitoringBaselineRow(Base):
    __tablename__ = "monitoring_baselines"
    __table_args__ = (UniqueConstraint("metric", "scope", "simulated", name="uq_baseline_scope"),)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    metric: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(64), nullable=False, default="host")
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    median_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    mad_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class IncidentRow(Base):
    __tablename__ = "incidents"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    root_cause_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    investigations: Mapped[list["InvestigationRow"]] = relationship(back_populates="incident")
    anomalies: Mapped[list["AnomalyRow"]] = relationship(back_populates="incident")


class AnomalyRow(Base):
    __tablename__ = "anomalies"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    metric: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    observed_value: Mapped[float] = mapped_column(Float, nullable=False)
    baseline_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(String(256), nullable=False)
    evidence_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("evidence_records.id", ondelete="SET NULL"), index=True
    )
    incident_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    incident: Mapped[IncidentRow | None] = relationship(back_populates="anomalies")


class InvestigationRow(Base):
    __tablename__ = "investigations"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    correlation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    incident_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )
    intent: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    state: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    iteration: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    escalated_to_user: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    incident: Mapped[IncidentRow | None] = relationship(back_populates="investigations")
    tasks: Mapped[list["InvestigationTaskRow"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    evidence_records: Mapped[list["EvidenceRecordRow"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    messages: Mapped[list["AgentMessageRow"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    hypotheses: Mapped[list["HypothesisRow"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    decision: Mapped["DecisionRow | None"] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", uselist=False
    )
    resolution_outcome: Mapped["ResolutionOutcomeRow | None"] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", uselist=False
    )


class InvestigationTaskRow(Base):
    __tablename__ = "investigation_tasks"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    depends_on_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    expected_evidence: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    investigation: Mapped[InvestigationRow] = relationship(back_populates="tasks")


class EvidenceRecordRow(Base):
    """Raw diagnostic tool measurements kept strictly separate from AI interpretations."""

    __tablename__ = "evidence_records"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    task_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigation_tasks.id", ondelete="SET NULL"), index=True
    )
    tool: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    data_json: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(String(256), nullable=True)
    audit_metadata_json: Mapped[dict[str, str]] = mapped_column(JSON, nullable=False, default=dict)
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    investigation: Mapped[InvestigationRow | None] = relationship(back_populates="evidence_records")


class AgentMessageRow(Base):
    __tablename__ = "agent_messages"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    correlation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    task_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigation_tasks.id", ondelete="SET NULL")
    )
    sender: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    recipient: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    message_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    evidence_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    investigation: Mapped[InvestigationRow] = relationship(back_populates="messages")


class HypothesisRow(Base):
    """AI-generated candidate explanations separated from raw tool observations."""

    __tablename__ = "hypotheses"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    explanation: Mapped[str] = mapped_column(String(512), nullable=False)
    alternative: Mapped[str] = mapped_column(String(512), nullable=False)
    supporting_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    contradicting_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_type: Mapped[str] = mapped_column(String(16), nullable=False, default="heuristic")
    action: Mapped[str] = mapped_column(String(512), nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    investigation: Mapped[InvestigationRow] = relationship(back_populates="hypotheses")


class DecisionRow(Base):
    __tablename__ = "decisions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        unique=True,
        index=True,
    )
    incident_summary: Mapped[str] = mapped_column(String(512), nullable=False)
    observed_symptoms_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    confirmed_facts_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    suspected_root_causes_json: Mapped[list[dict[str, object]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    alternative_explanations_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    supporting_evidence_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    contradicting_evidence_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    confidence_estimate: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    recommended_actions_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    missing_information_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    human_approval_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    investigation: Mapped[InvestigationRow] = relationship(back_populates="decision")


class ResolutionOutcomeRow(Base):
    __tablename__ = "resolution_outcomes"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        unique=True,
        index=True,
    )
    incident_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )
    resolved: Mapped[bool] = mapped_column(Boolean, nullable=False)
    confirmed_root_cause: Mapped[str | None] = mapped_column(String(512), nullable=True)
    solution_applied: Mapped[str | None] = mapped_column(String(512), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    investigation: Mapped[InvestigationRow] = relationship(back_populates="resolution_outcome")


class ModelEvaluationRow(Base):
    __tablename__ = "model_evaluations"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    provider: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    dataset: Mapped[str] = mapped_column(String(64), nullable=False)
    split: Mapped[str] = mapped_column(String(32), nullable=False)
    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    json_compliance: Mapped[float] = mapped_column(Float, nullable=False)
    mean_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class ProviderUsageRow(Base):
    __tablename__ = "provider_usage"
    __table_args__ = (UniqueConstraint("provider", "model_id", "day_utc", name="uq_provider_day"),)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    provider: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    day_utc: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    requests_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    estimated_cost_usd: Mapped[Decimal] = mapped_column(
        Numeric(10, 4), nullable=False, default=Decimal("0.00")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class AuditEventRow(Base):
    """Code-only operational audit record without untrusted prose or secrets."""

    __tablename__ = "audit_events"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    event: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    component: Mapped[str] = mapped_column(String(64), nullable=False, default="core", index=True)
    investigation_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), index=True
    )


class UserApprovalRow(Base):
    __tablename__ = "user_approvals"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), index=True
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    target_scope: Mapped[str] = mapped_column(String(253), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SemanticMemoryRow(MemoryBase):
    """Curated networking knowledge and verified protocol procedures."""

    __tablename__ = "semantic_memories"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    topic: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    protocol: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    trigger_codes_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    procedure: Mapped[str] = mapped_column(Text, nullable=False)
    verify_with: Mapped[str] = mapped_column(String(256), nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class ProceduralWorkflowRow(MemoryBase):
    """Outcome-scored troubleshooting workflows learned from verified investigations."""

    __tablename__ = "procedural_workflows"
    __table_args__ = (Index("ix_proc_intent", "intent", "resolved_count"),)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    intent: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    tool_sequence_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    preconditions: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    resolved_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unresolved_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_used_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
