from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

import pytest
from pydantic import ValidationError

from netra.audit import Event, Reason
from netra.core.exceptions import AuthorizationError, EmergencyStopError, PolicyDeniedError
from netra.schemas import (
    AgentMessage,
    AgentRole,
    AnomalyEvent,
    ApprovalRequest,
    ApprovalStatus,
    AuditEventRecord,
    BaselineSnapshot,
    DeviceRecord,
    FullDecision,
    HypothesisRecord,
    InterfaceRecord,
    LifecycleState,
    MessageType,
    ModelEvaluationRecord,
    NetworkObservation,
    PlanStep,
    ProviderUsageRecord,
    RiskLevel,
    Severity,
    StructuredPlan,
    TopologyLink,
    VerificationStatus,
)

NOW = datetime(2026, 12, 19, tzinfo=UTC)


def test_agent_message_and_plan_round_trip() -> None:
    inv_id = uuid4()
    corr_id = uuid4()
    step1 = PlanStep(tool_name="interfaces", expected_evidence="Active interface counters")
    step2 = PlanStep(
        tool_name="dns",
        priority=2,
        depends_on=(step1.task_id,),
        expected_evidence="Authorized resolver response",
        target_ref="service.example.test",
    )
    plan = StructuredPlan(investigation_id=inv_id, intent="performance", steps=(step1, step2))
    assert StructuredPlan.model_validate_json(plan.model_dump_json()) == plan

    msg = AgentMessage(
        investigation_id=inv_id,
        correlation_id=corr_id,
        sender=AgentRole.SUPERVISOR,
        recipient=AgentRole.PLANNER,
        message_type=MessageType.TASK_REQUEST,
        task_id=step1.task_id,
        payload={"intent": "performance", "iteration": 1},
        confidence=0.8,
    )
    assert AgentMessage.model_validate_json(msg.model_dump_json()) == msg

    with pytest.raises(ValidationError):
        AgentMessage(
            investigation_id=inv_id,
            correlation_id=corr_id,
            sender=AgentRole.SUPERVISOR,
            recipient=AgentRole.PLANNER,
            message_type=MessageType.TASK_REQUEST,
            confidence=1.5,
        )


def test_full_decision_and_network_schemas() -> None:
    ev_id = uuid4()
    hyp = HypothesisRecord(
        explanation="Resolver returned no answer",
        alternative="Split DNS policy or local resolver outage",
        supporting_ids=(ev_id,),
        confidence=0.6,
        action="Verify authorized DNS name and resolver status",
    )
    decision = FullDecision(
        incident_summary="DNS lookup failed for configured target.",
        observed_symptoms=("DNS check returned no answer",),
        confirmed_facts=("Interface en0 is up",),
        suspected_root_causes=(hyp,),
        alternative_explanations=("Local resolver misconfiguration",),
        supporting_evidence_ids=(ev_id,),
        contradicting_evidence=(),
        confidence_estimate=0.6,
        severity=Severity.WARNING,
        recommended_actions=("Verify DNS record",),
        missing_information=("Packet loss not measured",),
        verification_status=VerificationStatus.OBSERVATIONS_VERIFIED,
        human_approval_required=False,
    )
    assert FullDecision.model_validate_json(decision.model_dump_json()) == decision

    src = DeviceRecord(ip_address="192.168.1.10", role="host", authorized=True)
    dst = DeviceRecord(ip_address="192.168.1.1", role="gateway", authorized=True)
    link = TopologyLink(
        source_id=src.id,
        target_id=dst.id,
        link_type="default_route",
        link_source="observed",
        latency_ms=1.2,
        evidence_id=ev_id,
    )
    iface = InterfaceRecord(name="en0", is_up=True, bytes_sent=100, bytes_received=200)
    baseline = BaselineSnapshot(metric="latency_ms", sample_count=10, median_value=12.0)
    anomaly = AnomalyEvent(
        metric="latency_ms",
        observed_value=250.0,
        baseline_value=12.0,
        severity=Severity.WARNING,
        summary="Latency spike",
    )
    obs = NetworkObservation(category="dns", status="ok", values={"resolved": False})
    assert link.link_source == "observed"
    assert iface.errors_in == 0 and baseline.simulated is False
    assert anomaly.severity == Severity.WARNING and obs.status == "ok"
    assert len(LifecycleState) == 13


def test_governance_schemas_enforce_zero_cost_and_exceptions() -> None:
    usage = ProviderUsageRecord(
        provider="python",
        model_id="deterministic",
        day_utc="2026-12-19",
        requests_count=3,
    )
    assert usage.estimated_cost_usd == Decimal("0.00")
    for bad_cost in (Decimal("0.01"), Decimal("-0.01"), Decimal("NaN"), 0.0):
        with pytest.raises(ValidationError):
            ProviderUsageRecord(
                provider="groq",
                model_id="llama",
                day_utc="2026-12-19",
                requests_count=1,
                estimated_cost_usd=bad_cost,  # type: ignore[arg-type]
            )

    approval = ApprovalRequest(
        action="active_discovery",
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.0/24",
        expires_at=NOW + timedelta(minutes=5),
    )
    assert approval.status == ApprovalStatus.PENDING
    eval_rec = ModelEvaluationRecord(
        provider="python",
        model_id="deterministic",
        dataset="netra-intent-v1",
        split="held_out",
        accuracy=1.0,
        json_compliance=1.0,
        mean_latency_ms=0.1,
    )
    audit_rec = AuditEventRecord(event=Event.DENIED, reason=Reason.POLICY, component="policy")
    assert eval_rec.accuracy == 1.0 and audit_rec.event == Event.DENIED

    err = AuthorizationError("Denied", reason=Reason.UNAUTHORIZED_TARGET)
    assert isinstance(err, PolicyDeniedError)
    assert err.reason == Reason.UNAUTHORIZED_TARGET
    assert (
        EmergencyStopError("Stopped", reason=Reason.EMERGENCY_STOP).reason == Reason.EMERGENCY_STOP
    )
