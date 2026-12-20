"""Typed Pydantic-safe repositories over the 18 SQLAlchemy ORM models."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import UUID, uuid4

from pydantic import AwareDatetime
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from netra.agents.base import compress_messages
from netra.audit import Event, Reason
from netra.config import Contract
from netra.core.orchestrator import OrchestrationCheckpoint, OrchestrationResult
from netra.database.models import (
    AgentMessageRow,
    AuditEventRow,
    DecisionRow,
    EvidenceRecordRow,
    HypothesisRow,
    IncidentRow,
    InvestigationRow,
    InvestigationTaskRow,
    NetworkDeviceRow,
    NetworkInterfaceRow,
    NetworkLinkRow,
    NetworkObservationRow,
    ResolutionOutcomeRow,
    UserApprovalRow,
)
from netra.database.session import Database, ensure_utc
from netra.llm.contracts import Intent
from netra.policies.redaction import redact_text
from netra.schemas import (
    AgentMessage,
    AgentRole,
    ApprovalRequest,
    ApprovalStatus,
    AuditEventRecord,
    DeviceRecord,
    FullDecision,
    HypothesisRecord,
    InterfaceRecord,
    LifecycleState,
    MessageType,
    PlanStep,
    RiskLevel,
    Severity,
    StructuredPlan,
    TopologyGraph,
    TopologyLink,
    VerificationStatus,
)
from netra.tools.contracts import ToolResult


class InvestigationSummary(Contract):
    id: UUID
    correlation_id: UUID
    intent: Intent
    state: LifecycleState
    iteration: int
    escalated_to_user: bool
    simulated: bool
    created_at: AwareDatetime
    updated_at: AwareDatetime
    resolved: bool | None = None


class PersistedOutcome(Contract):
    id: UUID
    investigation_id: UUID
    incident_id: UUID | None = None
    resolved: bool
    confirmed_root_cause: str | None = None
    solution_applied: str | None = None
    notes: str | None = None
    recorded_at: AwareDatetime


class PersistedInvestigation(Contract):
    summary: InvestigationSummary
    evidence: tuple[ToolResult, ...] = ()
    hypotheses: tuple[HypothesisRecord, ...] = ()
    decision: FullDecision | None = None
    messages: tuple[AgentMessage, ...] = ()
    outcome: PersistedOutcome | None = None


class IncidentSummary(Contract):
    id: UUID
    title: str
    severity: Severity
    status: str
    root_cause_summary: str | None = None
    opened_at: AwareDatetime
    resolved_at: AwareDatetime | None = None
    simulated: bool = False


class DatabaseCheckpointStore:
    """Persistent CheckpointStore backed by the SQLAlchemy investigations/tasks/evidence tables."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save_checkpoint(self, checkpoint: OrchestrationCheckpoint) -> None:
        now = ensure_utc(checkpoint.updated_at)
        compressed_msgs = compress_messages(checkpoint.messages)
        with self._db.session(write=True) as sess:
            row = sess.get(InvestigationRow, checkpoint.investigation_id)
            if row is None:
                row = InvestigationRow(
                    id=checkpoint.investigation_id,
                    correlation_id=checkpoint.correlation_id,
                    intent=checkpoint.intent.value,
                    state=checkpoint.state.value,
                    iteration=checkpoint.iteration,
                    simulated=checkpoint.simulated,
                    created_at=now,
                    updated_at=now,
                )
                sess.add(row)
            else:
                row.state = checkpoint.state.value
                row.iteration = checkpoint.iteration
                row.intent = checkpoint.intent.value
                row.updated_at = now

            _sync_plans(sess, checkpoint.investigation_id, checkpoint.plans)
            _sync_evidence(sess, checkpoint.investigation_id, checkpoint.results)
            _sync_messages(sess, compressed_msgs)

    def load_checkpoint(self, investigation_id: UUID) -> OrchestrationCheckpoint | None:
        with self._db.session() as sess:
            row = sess.get(InvestigationRow, investigation_id)
            if row is None:
                return None
            return _row_to_checkpoint(sess, row)

    def list_checkpoints(self) -> tuple[OrchestrationCheckpoint, ...]:
        with self._db.session() as sess:
            rows = sess.scalars(
                select(InvestigationRow).order_by(InvestigationRow.updated_at.desc()).limit(100)
            ).all()
            return tuple(_row_to_checkpoint(sess, row) for row in rows)


class InvestigationRepository:
    """Clean CRUD repository mapping Pydantic domain objects to the 18 ORM tables."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save_orchestration_result(
        self,
        result: OrchestrationResult,
        *,
        incident_id: UUID | None = None,
    ) -> UUID | None:
        """Persist investigation, raw evidence, hypotheses, decision, topology, and FTS5 index."""
        now = datetime.now(UTC)
        created_incident_id = incident_id
        with self._db.session(write=True) as sess:
            decision = result.decision
            if (
                created_incident_id is None
                and decision is not None
                and decision.severity in {Severity.WARNING, Severity.CRITICAL}
            ):
                created_incident_id = uuid4()
                sess.add(
                    IncidentRow(
                        id=created_incident_id,
                        title=redact_text(decision.incident_summary, redact_network=False)[:256],
                        severity=decision.severity.value,
                        status="open",
                        root_cause_summary=(
                            redact_text(
                                decision.suspected_root_causes[0].explanation,
                                redact_network=False,
                            )
                            if decision.suspected_root_causes
                            else None
                        ),
                        opened_at=now,
                        simulated=result.simulated,
                    )
                )

            inv = sess.get(InvestigationRow, result.investigation_id)
            if inv is None:
                inv = InvestigationRow(
                    id=result.investigation_id,
                    correlation_id=result.correlation_id,
                    incident_id=created_incident_id,
                    intent=result.route.intent.value,
                    state=result.state.value,
                    iteration=max((p.iteration for p in result.plans), default=1),
                    escalated_to_user=result.escalated_to_user,
                    simulated=result.simulated,
                    created_at=now,
                    updated_at=now,
                )
                sess.add(inv)
            else:
                inv.incident_id = created_incident_id or inv.incident_id
                inv.intent = result.route.intent.value
                inv.state = result.state.value
                inv.iteration = max((p.iteration for p in result.plans), default=inv.iteration)
                inv.escalated_to_user = result.escalated_to_user
                inv.updated_at = now

            _sync_plans(sess, result.investigation_id, result.plans)
            _sync_evidence(sess, result.investigation_id, result.results)
            _sync_messages(sess, compress_messages(result.messages))

            verified_hyps = bool(
                result.verification
                and result.verification.status == VerificationStatus.OBSERVATIONS_VERIFIED
            )
            if result.analysis is not None:
                for existing_hyp in sess.scalars(
                    select(HypothesisRow).where(
                        HypothesisRow.investigation_id == result.investigation_id
                    )
                ).all():
                    sess.delete(existing_hyp)
                for hyp in result.analysis.hypotheses:
                    sess.add(
                        HypothesisRow(
                            investigation_id=result.investigation_id,
                            explanation=redact_text(hyp.explanation, redact_network=False)[:512],
                            alternative=redact_text(hyp.alternative, redact_network=False)[:512],
                            supporting_ids_json=[str(eid) for eid in hyp.supporting_ids],
                            contradicting_ids_json=[str(eid) for eid in hyp.contradicting_ids],
                            confidence=hyp.confidence,
                            confidence_type=hyp.confidence_type,
                            action=redact_text(hyp.action, redact_network=False)[:512],
                            verified=verified_hyps,
                        )
                    )

            if decision is not None:
                dec_row = sess.scalar(
                    select(DecisionRow).where(
                        DecisionRow.investigation_id == result.investigation_id
                    )
                )
                dec_payload = {
                    "incident_summary": redact_text(
                        decision.incident_summary, redact_network=False
                    )[:512],
                    "observed_symptoms_json": [
                        redact_text(s, redact_network=False) for s in decision.observed_symptoms
                    ],
                    "confirmed_facts_json": [
                        redact_text(s, redact_network=False) for s in decision.confirmed_facts
                    ],
                    "suspected_root_causes_json": [
                        h.model_dump(mode="json") for h in decision.suspected_root_causes
                    ],
                    "alternative_explanations_json": [
                        redact_text(s, redact_network=False)
                        for s in decision.alternative_explanations
                    ],
                    "supporting_evidence_ids_json": [
                        str(eid) for eid in decision.supporting_evidence_ids
                    ],
                    "contradicting_evidence_json": [
                        str(cid) for cid in decision.contradicting_evidence
                    ],
                    "confidence_estimate": decision.confidence_estimate,
                    "severity": decision.severity.value,
                    "recommended_actions_json": [
                        redact_text(a, redact_network=False) for a in decision.recommended_actions
                    ],
                    "missing_information_json": [
                        redact_text(m, redact_network=False) for m in decision.missing_information
                    ],
                    "verification_status": decision.verification_status.value,
                    "human_approval_required": decision.human_approval_required,
                }
                if dec_row is None:
                    sess.add(DecisionRow(investigation_id=result.investigation_id, **dec_payload))
                else:
                    for key, val in dec_payload.items():
                        setattr(dec_row, key, val)

                if self._db.is_sqlite:
                    fts_text = " ".join(
                        [
                            result.route.intent.value,
                            decision.severity.value,
                            decision.verification_status.value,
                            redact_text(decision.incident_summary, redact_network=False),
                            *(
                                redact_text(f, redact_network=False)
                                for f in decision.confirmed_facts
                            ),
                            *(r.tool for r in result.results if r.status == "ok"),
                        ]
                    )
                    conn = sess.connection()
                    conn.exec_driver_sql(
                        "DELETE FROM memory_fts WHERE category = 'episodic' AND item_id = ?",
                        (str(result.investigation_id),),
                    )
                    conn.exec_driver_sql(
                        "INSERT INTO memory_fts(category, item_id, title, content, verified) "
                        "VALUES(?, ?, ?, ?, ?)",
                        (
                            "episodic",
                            str(result.investigation_id),
                            redact_text(decision.incident_summary, redact_network=False)[:200],
                            fts_text,
                            "0",
                        ),
                    )

            if result.topology is not None:
                _upsert_topology(
                    sess, result.topology, known_evidence={r.id for r in result.results}
                )

        return created_incident_id

    def get_investigation(self, investigation_id: UUID) -> PersistedInvestigation | None:
        with self._db.session() as sess:
            inv = sess.get(InvestigationRow, investigation_id)
            if inv is None:
                return None
            summary = _row_to_summary(inv)
            ev_rows = sess.scalars(
                select(EvidenceRecordRow)
                .where(EvidenceRecordRow.investigation_id == investigation_id)
                .order_by(EvidenceRecordRow.collected_at.asc())
            ).all()
            evidence = tuple(_row_to_tool_result(row) for row in ev_rows)
            hyp_rows = sess.scalars(
                select(HypothesisRow)
                .where(HypothesisRow.investigation_id == investigation_id)
                .order_by(HypothesisRow.confidence.desc())
            ).all()
            hyps = tuple(_row_to_hypothesis(row) for row in hyp_rows)
            dec = _row_to_decision(inv.decision) if inv.decision is not None else None
            msg_rows = sess.scalars(
                select(AgentMessageRow)
                .where(AgentMessageRow.investigation_id == investigation_id)
                .order_by(AgentMessageRow.created_at.asc())
            ).all()
            messages = tuple(_row_to_agent_message(row) for row in msg_rows)
            outcome = (
                _row_to_outcome(inv.resolution_outcome)
                if inv.resolution_outcome is not None
                else None
            )
            return PersistedInvestigation(
                summary=summary,
                evidence=evidence,
                hypotheses=hyps,
                decision=dec,
                messages=messages,
                outcome=outcome,
            )

    def list_investigations(self, limit: int = 30) -> tuple[InvestigationSummary, ...]:
        bounded = max(1, min(limit, 100))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(InvestigationRow).order_by(InvestigationRow.updated_at.desc()).limit(bounded)
            ).all()
            return tuple(_row_to_summary(row) for row in rows)

    def list_incidents(self, limit: int = 30) -> tuple[IncidentSummary, ...]:
        bounded = max(1, min(limit, 100))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(IncidentRow).order_by(IncidentRow.opened_at.desc()).limit(bounded)
            ).all()
            return tuple(
                IncidentSummary(
                    id=row.id,
                    title=row.title,
                    severity=Severity(row.severity),
                    status=row.status,
                    root_cause_summary=row.root_cause_summary,
                    opened_at=ensure_utc(row.opened_at),
                    resolved_at=ensure_utc(row.resolved_at) if row.resolved_at else None,
                    simulated=row.simulated,
                )
                for row in rows
            )

    def save_topology(self, topology: TopologyGraph) -> None:
        with self._db.session(write=True) as sess:
            _upsert_topology(sess, topology, known_evidence=None)

    def list_devices(self) -> tuple[DeviceRecord, ...]:
        with self._db.session() as sess:
            rows = sess.scalars(
                select(NetworkDeviceRow).order_by(NetworkDeviceRow.last_seen.desc()).limit(500)
            ).all()
            return tuple(
                DeviceRecord(
                    id=row.id,
                    ip_address=row.ip_address,
                    mac_address=row.mac_address,
                    hostname=row.hostname,
                    role=cast(
                        Literal["gateway", "host", "resolver", "service", "unknown"], row.role
                    ),
                    authorized=row.authorized,
                    reachable=row.reachable,
                    first_seen=ensure_utc(row.first_seen),
                    last_seen=ensure_utc(row.last_seen),
                )
                for row in rows
            )

    def list_links(self) -> tuple[TopologyLink, ...]:
        with self._db.session() as sess:
            rows = sess.scalars(
                select(NetworkLinkRow).order_by(NetworkLinkRow.observed_at.desc()).limit(500)
            ).all()
            return tuple(
                TopologyLink(
                    source_id=row.source_id,
                    target_id=row.target_id,
                    link_type=cast(
                        Literal[
                            "l2_neighbor", "default_route", "dns_resolver", "tcp_service", "hop"
                        ],
                        row.link_type,
                    ),
                    link_source=cast(Literal["observed", "inferred"], row.link_source),
                    latency_ms=row.latency_ms,
                    evidence_id=row.evidence_id or row.id,
                )
                for row in rows
            )

    def save_interface(self, record: InterfaceRecord, *, device_id: UUID | None = None) -> UUID:
        row_id = uuid4()
        with self._db.session(write=True) as sess:
            sess.add(
                NetworkInterfaceRow(
                    id=row_id,
                    device_id=device_id,
                    name=record.name,
                    is_up=record.is_up,
                    speed_mbps=record.speed_mbps,
                    mtu=record.mtu,
                    bytes_sent=record.bytes_sent,
                    bytes_received=record.bytes_received,
                    errors_in=record.errors_in,
                    errors_out=record.errors_out,
                    drops_in=record.drops_in,
                    drops_out=record.drops_out,
                )
            )
        return row_id

    def save_approval(self, approval: ApprovalRequest) -> None:
        with self._db.session(write=True) as sess:
            row = sess.get(UserApprovalRow, approval.id)
            if row is None:
                sess.add(
                    UserApprovalRow(
                        id=approval.id,
                        investigation_id=approval.investigation_id,
                        action=approval.action,
                        risk_level=approval.risk_level.value,
                        target_scope=approval.target_scope,
                        status=approval.status.value,
                        requested_at=ensure_utc(approval.requested_at),
                        expires_at=ensure_utc(approval.expires_at),
                        decided_at=ensure_utc(approval.decided_at) if approval.decided_at else None,
                    )
                )
            else:
                row.status = approval.status.value
                row.decided_at = ensure_utc(approval.decided_at) if approval.decided_at else None

    def decide_approval(
        self,
        approval_id: UUID,
        status: ApprovalStatus,
        *,
        decided_at: datetime | None = None,
    ) -> ApprovalRequest:
        ts = ensure_utc(decided_at or datetime.now(UTC))
        with self._db.session(write=True) as sess:
            row = sess.get(UserApprovalRow, approval_id)
            if row is None:
                raise KeyError(approval_id)
            row.status = status.value
            row.decided_at = ts
            return ApprovalRequest(
                id=row.id,
                investigation_id=row.investigation_id,
                action=row.action,
                risk_level=RiskLevel(row.risk_level),
                target_scope=row.target_scope,
                status=ApprovalStatus(row.status),
                requested_at=ensure_utc(row.requested_at),
                expires_at=ensure_utc(row.expires_at),
                decided_at=ts,
            )

    def list_approvals(self, limit: int = 50) -> tuple[ApprovalRequest, ...]:
        bounded = max(1, min(limit, 100))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(UserApprovalRow).order_by(UserApprovalRow.requested_at.desc()).limit(bounded)
            ).all()
            return tuple(
                ApprovalRequest(
                    id=row.id,
                    investigation_id=row.investigation_id,
                    action=row.action,
                    risk_level=RiskLevel(row.risk_level),
                    target_scope=row.target_scope,
                    status=ApprovalStatus(row.status),
                    requested_at=ensure_utc(row.requested_at),
                    expires_at=ensure_utc(row.expires_at),
                    decided_at=ensure_utc(row.decided_at) if row.decided_at else None,
                )
                for row in rows
            )

    def record_audit_event(self, record: AuditEventRecord) -> None:
        with self._db.session(write=True) as sess:
            sess.add(
                AuditEventRow(
                    id=record.id,
                    timestamp=ensure_utc(record.timestamp),
                    event=record.event.value,
                    reason=record.reason.value if record.reason is not None else None,
                    component=record.component,
                    investigation_id=record.investigation_id,
                )
            )

    def list_audit_events(self, limit: int = 50) -> tuple[AuditEventRecord, ...]:
        bounded = max(1, min(limit, 200))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(AuditEventRow).order_by(AuditEventRow.timestamp.desc()).limit(bounded)
            ).all()
            return tuple(
                AuditEventRecord(
                    id=row.id,
                    timestamp=ensure_utc(row.timestamp),
                    event=Event(row.event),
                    reason=Reason(row.reason) if row.reason is not None else None,
                    component=row.component,
                    investigation_id=row.investigation_id,
                )
                for row in rows
            )

    def enforce_storage_budget(
        self, max_mb: int, *, db_path: Path | None = None, retain_observations: int = 2000
    ) -> int:
        """Prune oldest low-level telemetry observations when SQLite storage exceeds budget."""
        limit_bytes = max(16, max_mb) * 1024 * 1024
        resolved_path = db_path
        if resolved_path is None and self._db.is_sqlite and self._db.url.database:
            if self._db.url.database == ":memory:":
                return 0
            resolved_path = Path(self._db.url.database)
        if resolved_path is None or not resolved_path.is_file():
            return 0
        if resolved_path.stat().st_size <= limit_bytes:
            return 0

        with self._db.session(write=True) as sess:
            keep_ids = sess.scalars(
                select(NetworkObservationRow.id)
                .order_by(NetworkObservationRow.timestamp.desc())
                .limit(max(100, retain_observations))
            ).all()
            if not keep_ids:
                return 0
            res = sess.execute(
                delete(NetworkObservationRow).where(NetworkObservationRow.id.not_in(keep_ids))
            )
            return int(getattr(res, "rowcount", 0) or 0)


def _sync_plans(sess: Session, investigation_id: UUID, plans: tuple[StructuredPlan, ...]) -> None:
    for plan in plans:
        for step in plan.steps:
            if sess.get(InvestigationTaskRow, step.task_id) is None:
                sess.add(
                    InvestigationTaskRow(
                        id=step.task_id,
                        investigation_id=investigation_id,
                        tool_name=step.tool_name,
                        priority=step.priority,
                        depends_on_json=[str(dep) for dep in step.depends_on],
                        expected_evidence=step.expected_evidence[:256],
                        status="completed",
                    )
                )


def _sync_evidence(sess: Session, investigation_id: UUID, results: tuple[ToolResult, ...]) -> None:
    for res in results:
        if sess.get(EvidenceRecordRow, res.id) is None:
            sess.add(
                EvidenceRecordRow(
                    id=res.id,
                    investigation_id=investigation_id,
                    tool=res.tool,
                    status=res.status,
                    data_json=res.data,
                    error=redact_text(res.error, redact_network=False)[:256] if res.error else None,
                    audit_metadata_json=res.audit_metadata,
                    simulated=res.simulated,
                    collected_at=ensure_utc(res.timestamp),
                )
            )


def _sync_messages(sess: Session, messages: tuple[AgentMessage, ...]) -> None:
    for msg in messages:
        if sess.get(AgentMessageRow, msg.message_id) is None:
            sess.add(
                AgentMessageRow(
                    id=msg.message_id,
                    investigation_id=msg.investigation_id,
                    correlation_id=msg.correlation_id,
                    task_id=msg.task_id,
                    sender=msg.sender.value,
                    recipient=msg.recipient.value,
                    message_type=msg.message_type.value,
                    payload_json=dict(msg.payload),
                    evidence_ids_json=[str(eid) for eid in msg.evidence_ids],
                    status=msg.status,
                    confidence=msg.confidence,
                    created_at=ensure_utc(msg.timestamp),
                )
            )


def _upsert_topology(
    sess: Session, topology: TopologyGraph, *, known_evidence: set[UUID] | None
) -> None:
    id_map: dict[UUID, UUID] = {}
    for dev in topology.devices:
        existing = sess.scalar(
            select(NetworkDeviceRow).where(NetworkDeviceRow.ip_address == dev.ip_address)
        )
        if existing is None:
            row = NetworkDeviceRow(
                id=dev.id,
                ip_address=dev.ip_address,
                mac_address=dev.mac_address,
                hostname=dev.hostname,
                role=dev.role,
                authorized=dev.authorized,
                reachable=dev.reachable,
                first_seen=ensure_utc(dev.first_seen),
                last_seen=ensure_utc(dev.last_seen),
            )
            sess.add(row)
            id_map[dev.id] = dev.id
        else:
            existing.mac_address = dev.mac_address or existing.mac_address
            existing.hostname = dev.hostname or existing.hostname
            if dev.role != "unknown":
                existing.role = dev.role
            existing.authorized = existing.authorized or dev.authorized
            existing.reachable = dev.reachable
            existing.last_seen = ensure_utc(dev.last_seen)
            id_map[dev.id] = existing.id

    sess.flush()
    for link in topology.links:
        src_id = id_map.get(link.source_id, link.source_id)
        dst_id = id_map.get(link.target_id, link.target_id)
        if sess.get(NetworkDeviceRow, src_id) is None or sess.get(NetworkDeviceRow, dst_id) is None:
            continue
        ev_id: UUID | None = link.evidence_id
        if (known_evidence is not None and ev_id not in known_evidence) or sess.get(
            EvidenceRecordRow, link.evidence_id
        ) is None:
            ev_id = None
        sess.add(
            NetworkLinkRow(
                source_id=src_id,
                target_id=dst_id,
                link_type=link.link_type,
                link_source=link.link_source,
                latency_ms=link.latency_ms,
                evidence_id=ev_id,
            )
        )


def _row_to_checkpoint(sess: Session, row: InvestigationRow) -> OrchestrationCheckpoint:
    task_rows = sess.scalars(
        select(InvestigationTaskRow).where(InvestigationTaskRow.investigation_id == row.id)
    ).all()
    steps = tuple(
        PlanStep(
            task_id=t.id,
            tool_name=t.tool_name,
            priority=t.priority,
            depends_on=tuple(UUID(x) for x in t.depends_on_json),
            expected_evidence=t.expected_evidence,
        )
        for t in task_rows
    )
    plans = (
        (
            StructuredPlan(
                investigation_id=row.id,
                intent=row.intent,
                iteration=row.iteration,
                steps=steps,
            ),
        )
        if steps
        else ()
    )
    ev_rows = sess.scalars(
        select(EvidenceRecordRow).where(EvidenceRecordRow.investigation_id == row.id)
    ).all()
    msg_rows = sess.scalars(
        select(AgentMessageRow).where(AgentMessageRow.investigation_id == row.id)
    ).all()
    return OrchestrationCheckpoint(
        investigation_id=row.id,
        correlation_id=row.correlation_id,
        state=LifecycleState(row.state),
        iteration=row.iteration,
        intent=Intent(row.intent),
        plans=plans,
        results=tuple(_row_to_tool_result(e) for e in ev_rows),
        messages=tuple(_row_to_agent_message(m) for m in msg_rows),
        updated_at=ensure_utc(row.updated_at),
        simulated=row.simulated,
    )


def _row_to_summary(row: InvestigationRow) -> InvestigationSummary:
    return InvestigationSummary(
        id=row.id,
        correlation_id=row.correlation_id,
        intent=Intent(row.intent),
        state=LifecycleState(row.state),
        iteration=row.iteration,
        escalated_to_user=row.escalated_to_user,
        simulated=row.simulated,
        created_at=ensure_utc(row.created_at),
        updated_at=ensure_utc(row.updated_at),
        resolved=(row.resolution_outcome.resolved if row.resolution_outcome is not None else None),
    )


def _row_to_tool_result(row: EvidenceRecordRow) -> ToolResult:
    return ToolResult(
        id=row.id,
        timestamp=ensure_utc(row.collected_at),
        tool=row.tool,
        status=cast(
            Literal[
                "ok",
                "denied",
                "approval_required",
                "timeout",
                "unavailable",
                "invalid",
                "rate_limited",
            ],
            row.status,
        ),
        data=row.data_json,
        error=row.error,
        audit_metadata=row.audit_metadata_json,
        simulated=row.simulated,
    )


def _row_to_hypothesis(row: HypothesisRow) -> HypothesisRecord:
    return HypothesisRecord(
        explanation=row.explanation,
        alternative=row.alternative,
        supporting_ids=tuple(UUID(x) for x in row.supporting_ids_json),
        contradicting_ids=tuple(UUID(x) for x in row.contradicting_ids_json),
        confidence=row.confidence,
        confidence_type=cast(Literal["heuristic", "calibrated"], row.confidence_type),
        action=row.action,
    )


def _row_to_decision(row: DecisionRow) -> FullDecision:
    return FullDecision(
        incident_summary=row.incident_summary,
        observed_symptoms=tuple(row.observed_symptoms_json),
        confirmed_facts=tuple(row.confirmed_facts_json),
        suspected_root_causes=tuple(
            HypothesisRecord.model_validate_json(json.dumps(item))
            for item in row.suspected_root_causes_json
        ),
        alternative_explanations=tuple(row.alternative_explanations_json),
        supporting_evidence_ids=tuple(UUID(x) for x in row.supporting_evidence_ids_json),
        contradicting_evidence=tuple(UUID(x) for x in row.contradicting_evidence_json),
        confidence_estimate=row.confidence_estimate,
        severity=Severity(row.severity),
        recommended_actions=tuple(row.recommended_actions_json),
        missing_information=tuple(row.missing_information_json),
        verification_status=VerificationStatus(row.verification_status),
        human_approval_required=row.human_approval_required,
    )


def _row_to_agent_message(row: AgentMessageRow) -> AgentMessage:
    typed_payload = cast(dict[str, str | int | float | bool | None], row.payload_json)
    return AgentMessage(
        message_id=row.id,
        investigation_id=row.investigation_id,
        correlation_id=row.correlation_id,
        sender=AgentRole(row.sender),
        recipient=AgentRole(row.recipient),
        message_type=MessageType(row.message_type),
        timestamp=ensure_utc(row.created_at),
        task_id=row.task_id,
        payload=typed_payload,
        evidence_ids=tuple(UUID(x) for x in row.evidence_ids_json),
        status=cast(Literal["pending", "ok", "failed", "denied", "cancelled"], row.status),
        confidence=row.confidence,
    )


def _row_to_outcome(row: ResolutionOutcomeRow) -> PersistedOutcome:
    return PersistedOutcome(
        id=row.id,
        investigation_id=row.investigation_id,
        incident_id=row.incident_id,
        resolved=row.resolved,
        confirmed_root_cause=row.confirmed_root_cause,
        solution_applied=row.solution_applied,
        notes=row.notes,
        recorded_at=ensure_utc(row.recorded_at),
    )
