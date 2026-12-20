"""Autonomous multi-wave investigation orchestrator with checkpointing and recovery."""

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.agents.base import compress_messages
from netra.agents.connectivity import ConnectivityAgent
from netra.agents.discovery import DiscoveryAgent
from netra.agents.dns import DnsAgent
from netra.agents.knowledge import NetworkKnowledgeAgent
from netra.agents.performance import PerformanceAgent
from netra.agents.planner import PlanBundle, PlannerAgent
from netra.agents.reporter import IncidentReport, ReporterAgent
from netra.agents.root_cause import RootCauseAgent, RootCauseAnalysis
from netra.agents.security import DefensiveSecurityAgent
from netra.agents.specialist_base import SpecialistReport
from netra.agents.supervisor import SupervisorAgent
from netra.agents.traffic import TrafficAgent
from netra.agents.verifier import VerificationAgent, VerificationOutcome
from netra.audit import AuditComponent, Event, Reason, audit
from netra.config import Contract
from netra.core.event_bus import BusEvent, EventBus
from netra.core.exceptions import BudgetExceededError, EmergencyStopError
from netra.core.state_machine import (
    TERMINAL_STATES,
    InvestigationStateMachine,
    StateTransitionRecord,
)
from netra.core.task_manager import RetryPolicy, StepRunner, TaskManager
from netra.decision import decide_full
from netra.llm.contracts import Intent, Route
from netra.llm.gateway import Gateway
from netra.schemas.agents import (
    AgentMessage,
    AgentRole,
    FullDecision,
    MessageType,
    StructuredPlan,
)
from netra.schemas.common import LifecycleState, VerificationStatus
from netra.schemas.network import TopologyGraph
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


class OrchestrationCheckpoint(Contract):
    investigation_id: UUID
    correlation_id: UUID
    state: LifecycleState
    iteration: int = Field(ge=1)
    intent: Intent
    plans: tuple[StructuredPlan, ...] = ()
    results: tuple[ToolResult, ...] = ()
    messages: tuple[AgentMessage, ...] = ()
    pending_approval_id: UUID | None = None
    updated_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    simulated: bool = False


class CheckpointStore(Protocol):
    def save_checkpoint(self, checkpoint: OrchestrationCheckpoint) -> None: ...
    def load_checkpoint(self, investigation_id: UUID) -> OrchestrationCheckpoint | None: ...
    def list_checkpoints(self) -> tuple[OrchestrationCheckpoint, ...]: ...


class InMemoryCheckpointStore:
    def __init__(self) -> None:
        self._records: dict[UUID, OrchestrationCheckpoint] = {}

    def save_checkpoint(self, checkpoint: OrchestrationCheckpoint) -> None:
        self._records[checkpoint.investigation_id] = checkpoint

    def load_checkpoint(self, investigation_id: UUID) -> OrchestrationCheckpoint | None:
        return self._records.get(investigation_id)

    def list_checkpoints(self) -> tuple[OrchestrationCheckpoint, ...]:
        return tuple(self._records.values())


class OrchestrationResult(Contract):
    investigation_id: UUID
    correlation_id: UUID
    state: LifecycleState
    route: Route
    plans: tuple[StructuredPlan, ...]
    results: tuple[ToolResult, ...]
    messages: tuple[AgentMessage, ...]
    history: tuple[StateTransitionRecord, ...]
    specialist_reports: tuple[SpecialistReport, ...] = ()
    analysis: RootCauseAnalysis | None = None
    verification: VerificationOutcome | None = None
    decision: FullDecision | None = None
    report: IncidentReport | None = None
    topology: TopologyGraph | None = None
    escalated_to_user: bool = False
    simulated: bool = False


class Orchestrator:
    """Drives bounded multi-wave investigations with state persistence and safe recovery."""

    def __init__(
        self,
        gateway: Gateway,
        executor: Executor,
        *,
        bus: EventBus | None = None,
        checkpoints: CheckpointStore | None = None,
        retry_policy: RetryPolicy | None = None,
        use_verifier_model: bool = False,
        simulated: bool = False,
    ) -> None:
        self.gateway = gateway
        self.executor = executor
        self.bus = bus or EventBus()
        self.checkpoints: CheckpointStore = checkpoints or InMemoryCheckpointStore()
        self.supervisor = SupervisorAgent(gateway)
        self.planner = PlannerAgent(gateway.settings)
        self.root_cause = RootCauseAgent()
        self.verifier = VerificationAgent()
        self.reporter = ReporterAgent()
        self.tasks = TaskManager(max_concurrency=4, retry_policy=retry_policy)
        self.use_verifier_model = use_verifier_model
        self.simulated = simulated

    def _run_specialists(
        self, *, intent: Intent, results: tuple[ToolResult, ...]
    ) -> tuple[tuple[SpecialistReport, ...], TopologyGraph | None]:
        settings = self.gateway.settings
        discovery = DiscoveryAgent(
            authorization=settings.authorization,
            targets=settings.targets,
        ).analyze_results(results)
        connectivity = ConnectivityAgent().analyze_results(results)
        dns = DnsAgent().analyze_results(results)
        performance = PerformanceAgent().analyze_results(results)
        traffic = TrafficAgent().analyze_results(results)
        security = DefensiveSecurityAgent(
            authorization=settings.authorization,
            targets=settings.targets,
        ).analyze_results(results)
        prior_reports = (discovery, connectivity, dns, performance, traffic, security)
        codes = tuple(f.code for rep in prior_reports for f in rep.findings)
        knowledge = NetworkKnowledgeAgent(intent=intent, finding_codes=codes).analyze_results(
            results
        )
        return (*prior_reports, knowledge), discovery.topology

    async def _emit(
        self,
        *,
        machine: InvestigationStateMachine,
        correlation_id: UUID,
        event_type: str,
        agent: AgentRole | None = None,
        evidence_ids: tuple[UUID, ...] = (),
        summary: str = "",
    ) -> None:
        await self.bus.publish(
            BusEvent(
                investigation_id=machine.investigation_id,
                correlation_id=correlation_id,
                event_type=event_type,
                state=machine.state,
                agent=agent,
                evidence_ids=evidence_ids,
                summary=summary[:256],
            )
        )

    def _save_checkpoint(
        self,
        *,
        machine: InvestigationStateMachine,
        correlation_id: UUID,
        intent: Intent,
        plans: list[StructuredPlan],
        results: list[ToolResult],
        messages: list[AgentMessage],
        pending_approval_id: UUID | None = None,
    ) -> None:
        self.checkpoints.save_checkpoint(
            OrchestrationCheckpoint(
                investigation_id=machine.investigation_id,
                correlation_id=correlation_id,
                state=machine.state,
                iteration=machine.iteration,
                intent=intent,
                plans=tuple(plans),
                results=tuple(results),
                messages=compress_messages(tuple(messages)),
                pending_approval_id=pending_approval_id,
                simulated=self.simulated,
            )
        )

    def recover_unfinished(
        self, *, max_age: timedelta = timedelta(minutes=5), now: datetime | None = None
    ) -> tuple[OrchestrationCheckpoint, ...]:
        """Mark stale interrupted jobs FAILED; never replay interrupted network probes."""
        current = (now or datetime.now(UTC)).astimezone(UTC)
        recovered: list[OrchestrationCheckpoint] = []
        for item in self.checkpoints.list_checkpoints():
            if item.state in TERMINAL_STATES:
                continue
            if item.state == LifecycleState.WAITING_FOR_APPROVAL:
                continue
            if current - item.updated_at.astimezone(UTC) >= max_age:
                failed = item.model_copy(
                    update={"state": LifecycleState.FAILED, "updated_at": current}
                )
                self.checkpoints.save_checkpoint(failed)
                recovered.append(failed)
                audit(
                    Event.DISABLED,
                    reason=Reason.TIMEOUT,
                    component=AuditComponent.ORCHESTRATOR,
                )
        return tuple(recovered)

    async def run(
        self,
        objective: str | Intent,
        *,
        step_runner: StepRunner | None = None,
        approvals: Mapping[UUID, UUID] | None = None,
        investigation_id: UUID | None = None,
    ) -> OrchestrationResult:
        inv_id = investigation_id or uuid4()
        corr_id = uuid4()
        max_iter = self.gateway.settings.limits.max_agent_iterations
        machine = InvestigationStateMachine(inv_id, max_iterations=max_iter)
        plans: list[StructuredPlan] = []
        results: list[ToolResult] = []
        messages: list[AgentMessage] = []
        route = Route(intent=Intent.OVERVIEW, engine="python", elapsed_ms=0.0)
        escalated = False

        async def _execute_tool(
            tool: ToolName, params: Mapping[str, object], approval_id: UUID | None
        ) -> ToolResult:
            if step_runner is not None:
                return await step_runner(tool, params, approval_id)
            return await self.executor.run_tool(tool, params=params, approval_id=approval_id)

        try:
            async with asyncio.timeout(self.gateway.settings.timeout_seconds + 10):
                if self.gateway.policy.emergency_stopped:
                    raise EmergencyStopError("Emergency stop active", reason=Reason.EMERGENCY_STOP)

                machine.transition(LifecycleState.PLANNING, reason="Triage and planning started")
                assessment = await self.supervisor.triage(objective)
                route = assessment.route
                messages.append(
                    self.supervisor.build_message(
                        investigation_id=inv_id,
                        correlation_id=corr_id,
                        recipient=AgentRole.PLANNER,
                        message_type=MessageType.TASK_REQUEST,
                        payload={
                            "intent": route.intent.value,
                            "needs_investigation": assessment.needs_investigation,
                        },
                    )
                )
                self._save_checkpoint(
                    machine=machine,
                    correlation_id=corr_id,
                    intent=route.intent,
                    plans=plans,
                    results=results,
                    messages=messages,
                )
                await self._emit(
                    machine=machine,
                    correlation_id=corr_id,
                    event_type="state.planning",
                    agent=AgentRole.SUPERVISOR,
                    summary=f"Intent classified as {route.intent.value}",
                )

                if not assessment.needs_investigation:
                    escalated = True
                    analysis = self.root_cause.synthesize(reports=(), results=())
                    verification = self.verifier.verify(results=(), reports=(), analysis=analysis)
                    decision = decide_full(
                        intent=route.intent,
                        results=(),
                        analysis=analysis,
                        verification=verification,
                    )
                    report = self.reporter.render_report(
                        investigation_id=inv_id,
                        intent=route.intent,
                        decision=decision,
                        verification=verification,
                        simulated=self.simulated,
                    )
                    machine.transition(LifecycleState.REPORTING, reason="No tool execution needed")
                    machine.transition(LifecycleState.COMPLETED, reason="Escalated to user")
                    self._save_checkpoint(
                        machine=machine,
                        correlation_id=corr_id,
                        intent=route.intent,
                        plans=plans,
                        results=results,
                        messages=messages,
                    )
                    return OrchestrationResult(
                        investigation_id=inv_id,
                        correlation_id=corr_id,
                        state=machine.state,
                        route=route,
                        plans=tuple(plans),
                        results=tuple(results),
                        messages=compress_messages(tuple(messages)),
                        history=machine.history,
                        analysis=analysis,
                        verification=verification,
                        decision=decision,
                        report=report,
                        escalated_to_user=True,
                        simulated=self.simulated,
                    )

                bundle: PlanBundle = self.planner.build_plan(
                    investigation_id=inv_id,
                    intent=route.intent,
                    iteration=machine.iteration,
                )
                specialist_reports: tuple[SpecialistReport, ...] = ()
                topology: TopologyGraph | None = None
                analysis = self.root_cause.synthesize(reports=(), results=())
                verification = self.verifier.verify(results=(), reports=(), analysis=analysis)
                conflict_replanned = False
                while True:
                    if self.gateway.policy.emergency_stopped:
                        raise EmergencyStopError(
                            "Emergency stop active", reason=Reason.EMERGENCY_STOP
                        )
                    plans.append(bundle.plan)
                    messages.append(
                        self.planner.build_message(
                            investigation_id=inv_id,
                            correlation_id=corr_id,
                            recipient=AgentRole.SUPERVISOR,
                            message_type=MessageType.TASK_RESULT,
                            payload={
                                "iteration": bundle.plan.iteration,
                                "steps": len(bundle.plan.steps),
                            },
                        )
                    )
                    if not bundle.plan.steps:
                        break

                    machine.transition(LifecycleState.EXECUTING, reason="Running diagnostic DAG")
                    self._save_checkpoint(
                        machine=machine,
                        correlation_id=corr_id,
                        intent=route.intent,
                        plans=plans,
                        results=results,
                        messages=messages,
                    )
                    await self._emit(
                        machine=machine,
                        correlation_id=corr_id,
                        event_type="state.executing",
                        agent=AgentRole.PLANNER,
                        summary=f"Executing {len(bundle.plan.steps)} diagnostic tasks",
                    )

                    records = await self.tasks.execute_plan(
                        bundle.plan,
                        _execute_tool,
                        step_params=bundle.step_params,
                        approvals=approvals,
                    )
                    wave_results = tuple(rec.result for rec in records)
                    results.extend(wave_results)
                    evidence_ids = tuple(res.id for res in wave_results)

                    machine.transition(
                        LifecycleState.ANALYZING,
                        reason="Analyzing collected evidence",
                        evidence_ids=evidence_ids,
                    )
                    specialist_reports, topology = self._run_specialists(
                        intent=route.intent,
                        results=tuple(results),
                    )
                    analysis = self.root_cause.synthesize(
                        reports=specialist_reports,
                        results=tuple(results),
                    )
                    messages.append(
                        self.root_cause.build_message(
                            investigation_id=inv_id,
                            correlation_id=corr_id,
                            recipient=AgentRole.VERIFIER,
                            message_type=MessageType.EVIDENCE_UPDATE,
                            evidence_ids=evidence_ids,
                            payload={
                                "hypotheses": len(analysis.hypotheses),
                                "facts": len(analysis.confirmed_facts),
                            },
                        )
                    )
                    await self._emit(
                        machine=machine,
                        correlation_id=corr_id,
                        event_type="state.analyzing",
                        agent=AgentRole.ROOT_CAUSE,
                        evidence_ids=evidence_ids,
                        summary=(
                            f"Analyzed {len(wave_results)} tool outputs; "
                            f"{len(analysis.hypotheses)} candidate hypothesis(es)"
                        ),
                    )

                    should_replan, replan_reason = self.supervisor.should_replan(
                        intent=route.intent,
                        results=tuple(results),
                        iteration=machine.iteration,
                        max_iterations=max_iter,
                    )
                    if should_replan:
                        next_bundle = self.planner.build_plan(
                            investigation_id=inv_id,
                            intent=route.intent,
                            iteration=machine.iteration + 1,
                            prior_results=tuple(results),
                            requested_tools=analysis.requested_tools,
                        )
                        if next_bundle.plan.steps:
                            machine.transition(LifecycleState.REPLANNING, reason=replan_reason)
                            messages.append(
                                self.supervisor.build_message(
                                    investigation_id=inv_id,
                                    correlation_id=corr_id,
                                    recipient=AgentRole.PLANNER,
                                    message_type=MessageType.REPLAN_REQUEST,
                                    evidence_ids=evidence_ids,
                                    payload={"reason": replan_reason},
                                )
                            )
                            machine.transition(
                                LifecycleState.PLANNING, reason="Prepared follow-up plan"
                            )
                            bundle = next_bundle
                            continue

                    machine.transition(
                        LifecycleState.VERIFYING,
                        reason="Verifying collected observations",
                        evidence_ids=evidence_ids,
                    )
                    verification = await self.verifier.verify_with_optional_model(
                        gateway=self.gateway,
                        results=tuple(results),
                        reports=specialist_reports,
                        analysis=analysis,
                        use_model=self.use_verifier_model,
                    )
                    messages.append(
                        self.verifier.build_message(
                            investigation_id=inv_id,
                            correlation_id=corr_id,
                            recipient=AgentRole.REPORTER,
                            message_type=MessageType.VERIFICATION_RESULT,
                            evidence_ids=evidence_ids,
                            payload={
                                "status": verification.status.value,
                                "verified_count": len(verification.verified_findings),
                                "contradictions": len(verification.contradicting_evidence_ids),
                                "rejected": len(verification.rejected_claims),
                            },
                        )
                    )
                    await self._emit(
                        machine=machine,
                        correlation_id=corr_id,
                        event_type="state.verifying",
                        agent=AgentRole.VERIFIER,
                        evidence_ids=evidence_ids,
                        summary=f"Verification status: {verification.status.value}",
                    )
                    if (
                        verification.status == VerificationStatus.CONFLICTING_EVIDENCE
                        and not conflict_replanned
                        and machine.iteration < max_iter
                    ):
                        next_bundle = self.planner.build_plan(
                            investigation_id=inv_id,
                            intent=route.intent,
                            iteration=machine.iteration + 1,
                            prior_results=tuple(results),
                            requested_tools=verification.requested_tools,
                            allow_repeat=True,
                        )
                        if next_bundle.plan.steps:
                            conflict_replanned = True
                            machine.transition(
                                LifecycleState.REPLANNING,
                                reason="Repeating conflicting diagnostic checks",
                            )
                            messages.append(
                                self.verifier.build_message(
                                    investigation_id=inv_id,
                                    correlation_id=corr_id,
                                    recipient=AgentRole.PLANNER,
                                    message_type=MessageType.REPLAN_REQUEST,
                                    evidence_ids=verification.contradicting_evidence_ids,
                                    payload={
                                        "reason": "Conflicting measurements detected",
                                        "tools": ",".join(verification.requested_tools),
                                    },
                                )
                            )
                            machine.transition(
                                LifecycleState.PLANNING, reason="Prepared conflict repeat plan"
                            )
                            bundle = next_bundle
                            continue
                    break

                _, escalated = self.supervisor.assess_sufficiency(
                    results=tuple(results),
                    iteration=machine.iteration,
                    max_iterations=max_iter,
                )
                need_approval = any(r.status == "approval_required" for r in results)
                decision = decide_full(
                    intent=route.intent,
                    results=tuple(results),
                    analysis=analysis,
                    verification=verification,
                    approval_required=need_approval,
                )
                report = self.reporter.render_report(
                    investigation_id=inv_id,
                    intent=route.intent,
                    decision=decision,
                    verification=verification,
                    specialist_reports=specialist_reports,
                    results=tuple(results),
                    topology=topology,
                    simulated=self.simulated,
                )
                if need_approval:
                    machine.transition(
                        LifecycleState.WAITING_FOR_APPROVAL,
                        reason="Restricted probe requires explicit human approval",
                    )
                    self._save_checkpoint(
                        machine=machine,
                        correlation_id=corr_id,
                        intent=route.intent,
                        plans=plans,
                        results=results,
                        messages=messages,
                    )
                    await self._emit(
                        machine=machine,
                        correlation_id=corr_id,
                        event_type="state.waiting_for_approval",
                        agent=AgentRole.SUPERVISOR,
                        summary="Waiting for explicit human approval",
                    )
                    return OrchestrationResult(
                        investigation_id=inv_id,
                        correlation_id=corr_id,
                        state=machine.state,
                        route=route,
                        plans=tuple(plans),
                        results=tuple(results),
                        messages=compress_messages(tuple(messages)),
                        history=machine.history,
                        specialist_reports=specialist_reports,
                        analysis=analysis,
                        verification=verification,
                        decision=decision,
                        report=report,
                        topology=topology,
                        escalated_to_user=True,
                        simulated=self.simulated,
                    )

                machine.transition(LifecycleState.REPORTING, reason="Finalizing report and trace")
                await self._emit(
                    machine=machine,
                    correlation_id=corr_id,
                    event_type="state.reporting",
                    agent=AgentRole.REPORTER,
                    summary=decision.incident_summary,
                )
                machine.transition(LifecycleState.COMPLETED, reason="Investigation completed")
                self._save_checkpoint(
                    machine=machine,
                    correlation_id=corr_id,
                    intent=route.intent,
                    plans=plans,
                    results=results,
                    messages=messages,
                )
                await self._emit(
                    machine=machine,
                    correlation_id=corr_id,
                    event_type="state.completed",
                    agent=AgentRole.REPORTER,
                    summary="Investigation finished",
                )
                return OrchestrationResult(
                    investigation_id=inv_id,
                    correlation_id=corr_id,
                    state=machine.state,
                    route=route,
                    plans=tuple(plans),
                    results=tuple(results),
                    messages=compress_messages(tuple(messages)),
                    history=machine.history,
                    specialist_reports=specialist_reports,
                    analysis=analysis,
                    verification=verification,
                    decision=decision,
                    report=report,
                    topology=topology,
                    escalated_to_user=escalated,
                    simulated=self.simulated,
                )
        except asyncio.CancelledError:
            if not machine.is_terminal:
                machine.transition(LifecycleState.CANCELLED, reason="Investigation cancelled")
                self._save_checkpoint(
                    machine=machine,
                    correlation_id=corr_id,
                    intent=route.intent,
                    plans=plans,
                    results=results,
                    messages=messages,
                )
                await self._emit(
                    machine=machine,
                    correlation_id=corr_id,
                    event_type="state.cancelled",
                    summary="Investigation cancelled",
                )
            raise
        except (BudgetExceededError, EmergencyStopError, TimeoutError, Exception):
            if not machine.is_terminal:
                machine.transition(LifecycleState.FAILED, reason="Investigation aborted")
                self._save_checkpoint(
                    machine=machine,
                    correlation_id=corr_id,
                    intent=route.intent,
                    plans=plans,
                    results=results,
                    messages=messages,
                )
                await self._emit(
                    machine=machine,
                    correlation_id=corr_id,
                    event_type="state.failed",
                    summary="Investigation failed",
                )
            raise
