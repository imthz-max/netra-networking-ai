import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from netra.agents import AgentContext, PlannerAgent, SupervisorAgent, compress_messages
from netra.config import Settings
from netra.core.event_bus import BusEvent, EventBus
from netra.core.exceptions import BudgetExceededError, EmergencyStopError, StateTransitionError
from netra.core.orchestrator import InMemoryCheckpointStore, OrchestrationCheckpoint, Orchestrator
from netra.core.state_machine import InvestigationStateMachine
from netra.core.task_manager import RetryPolicy, TaskManager
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.schemas import (
    AgentMessage,
    AgentRole,
    LifecycleState,
    MessageType,
    PlanStep,
    StructuredPlan,
)
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


def test_state_machine_transitions_and_loop_bounds() -> None:
    inv_id = uuid4()
    sm = InvestigationStateMachine(inv_id, max_iterations=2)
    assert sm.state == LifecycleState.IDLE and not sm.is_terminal

    sm.transition(LifecycleState.OBSERVING)
    sm.transition(LifecycleState.ANOMALY_DETECTED)
    sm.transition(LifecycleState.PLANNING)
    sm.transition(LifecycleState.EXECUTING)
    sm.transition(LifecycleState.ANALYZING)
    sm.transition(LifecycleState.REPLANNING, reason="Missing gateway RTT")
    assert sm.iteration == 2
    sm.transition(LifecycleState.PLANNING)
    sm.transition(LifecycleState.EXECUTING)
    sm.transition(LifecycleState.ANALYZING)

    # Exceeding max_iterations raises BudgetExceededError.
    with pytest.raises(BudgetExceededError):
        sm.transition(LifecycleState.REPLANNING, reason="Should stop infinite loop")

    sm.transition(LifecycleState.VERIFYING)
    sm.transition(LifecycleState.WAITING_FOR_APPROVAL)
    sm.transition(LifecycleState.EXECUTING)
    sm.transition(LifecycleState.ANALYZING)
    sm.transition(LifecycleState.VERIFYING)
    sm.transition(LifecycleState.REPORTING)
    sm.transition(LifecycleState.COMPLETED)
    assert sm.is_terminal

    with pytest.raises(StateTransitionError):
        sm.transition(LifecycleState.PLANNING)


async def test_event_bus_and_message_compression() -> None:
    bus = EventBus(max_history=20)
    sync_seen: list[str] = []
    async_seen: list[str] = []

    def on_sync(ev: BusEvent) -> None:
        sync_seen.append(ev.event_type)

    async def on_async(ev: BusEvent) -> None:
        async_seen.append(ev.event_type)

    bus.subscribe(on_sync)
    bus.subscribe(on_async)
    inv = uuid4()
    corr = uuid4()
    await bus.publish(
        BusEvent(
            investigation_id=inv,
            correlation_id=corr,
            event_type="state.planning",
            state=LifecycleState.PLANNING,
            agent=AgentRole.PLANNER,
        )
    )
    bus.unsubscribe(on_sync)
    await bus.publish(
        BusEvent(
            investigation_id=uuid4(),
            correlation_id=corr,
            event_type="state.completed",
            state=LifecycleState.COMPLETED,
        )
    )
    assert sync_seen == ["state.planning"]
    assert async_seen == ["state.planning", "state.completed"]
    assert len(bus.events_for(inv)) == 1

    msgs = tuple(
        AgentMessage(
            investigation_id=inv,
            correlation_id=corr,
            sender=AgentRole.SUPERVISOR,
            recipient=AgentRole.PLANNER,
            message_type=MessageType.TASK_REQUEST,
            payload={"note": f"api_key=secret-{i} " + ("x" * 300)},
        )
        for i in range(15)
    )
    compressed = compress_messages(msgs, max_messages=5, max_string_chars=64)
    assert len(compressed) == 5
    for msg in compressed:
        note = str(msg.payload["note"])
        assert "secret-" not in note and len(note) <= 64


async def test_task_manager_dag_parallelism_retries_and_cycle_rejection() -> None:
    inv = uuid4()
    s1 = PlanStep(tool_name="interfaces", priority=1, expected_evidence="ifaces")
    s2 = PlanStep(tool_name="route", priority=1, expected_evidence="route")
    s3 = PlanStep(
        tool_name="dns",
        priority=2,
        depends_on=(s1.task_id, s2.task_id),
        expected_evidence="dns",
        target_ref="app.example.test",
    )
    # Cycle detection
    c1 = PlanStep(tool_name="interfaces", depends_on=(s1.task_id,), expected_evidence="x")
    c2 = PlanStep(
        task_id=s1.task_id, tool_name="route", depends_on=(c1.task_id,), expected_evidence="y"
    )
    with pytest.raises(ValueError, match="Cycle"):
        TaskManager.validate_dag((c1, c2))

    wave1_started: set[str] = set()
    wave1_both = asyncio.Event()
    order: list[str] = []
    route_attempts = 0

    async def fake_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        nonlocal route_attempts
        if tool in {ToolName.INTERFACES, ToolName.ROUTE}:
            wave1_started.add(tool.value)
            if wave1_started == {"interfaces", "route"}:
                wave1_both.set()
            await asyncio.wait_for(wave1_both.wait(), 2)
        if tool == ToolName.ROUTE:
            route_attempts += 1
            if route_attempts == 1:
                return ToolResult(tool="route", status="timeout", error="transient")
        order.append(tool.value)
        return ToolResult(tool=tool.value, status="ok", data={"ok": True})

    manager = TaskManager(
        max_concurrency=4, retry_policy=RetryPolicy(max_retries=1, backoff_seconds=0)
    )
    plan = StructuredPlan(investigation_id=inv, intent="overview", steps=(s1, s2, s3))
    records = await manager.execute_plan(plan, fake_runner)
    assert [r.result.status for r in records] == ["ok", "ok", "ok"]
    assert records[1].attempts == 2
    assert order[-1] == "dns"

    # Denied upstream blocks dependent downstream step safely.
    async def denied_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        if tool == ToolName.ROUTE:
            return ToolResult(tool="route", status="denied", error="denied")
        return ToolResult(tool=tool.value, status="ok", data={"ok": True})

    records_denied = await manager.execute_plan(plan, denied_runner)
    assert records_denied[2].result.status == "denied"


async def test_orchestrator_replanning_unknown_escalation_cancellation_and_recovery(
    tmp_path: Path,
) -> None:
    settings = Settings.model_validate(
        {
            "targets": {"dns_name": "app.example.test"},
            "authorization": {
                "allowed_hosts": ["192.168.1.1"],
                "allowed_resolvers": ["1.1.1.1"],
            },
            "limits": {"max_agent_iterations": 3},
        }
    )
    gw = Gateway(settings, data_dir=tmp_path)
    store = InMemoryCheckpointStore()
    bus = EventBus()
    orchestrator = Orchestrator(
        gw,
        Executor(settings.targets, policy=gw.policy),
        bus=bus,
        checkpoints=store,
        simulated=True,
    )

    # 1. Unknown request escalates cleanly without running tools.
    unknown_res = await orchestrator.run("Write a poem.")
    assert unknown_res.state == LifecycleState.COMPLETED
    assert unknown_res.escalated_to_user is True
    assert unknown_res.plans == () and unknown_res.results == ()

    # 2. Multi-wave replanning adds PING for authorized gateway and DNS_COMPARE after negative DNS.
    seen_tools: list[ToolName] = []

    async def sim_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        seen_tools.append(tool)
        if tool == ToolName.ROUTE:
            return ToolResult(
                tool="route",
                status="ok",
                data={"default_route": True, "gateway_ip": "192.168.1.1"},
                simulated=True,
            )
        if tool == ToolName.DNS:
            return ToolResult(
                tool="dns",
                status="ok",
                data={"hostname": "app.example.test", "resolved": False, "dns_ms": 12.0},
                simulated=True,
            )
        return ToolResult(tool=tool.value, status="ok", data={"ok": True}, simulated=True)

    result = await orchestrator.run("DNS is failing", step_runner=sim_runner)
    assert result.state == LifecycleState.COMPLETED
    assert len(result.plans) == 2
    assert ToolName.PING in seen_tools and ToolName.DNS_COMPARE in seen_tools
    assert any(msg.message_type == MessageType.REPLAN_REQUEST for msg in result.messages)
    assert store.load_checkpoint(result.investigation_id) is not None

    # 3. Cancellation transitions cleanly to CANCELLED.
    gate = asyncio.Event()
    started = asyncio.Event()

    async def blocking_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        started.set()
        await gate.wait()
        return ToolResult(tool=tool.value, status="ok", data={"ok": True})

    task = asyncio.create_task(orchestrator.run("Network health", step_runner=blocking_runner))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    cancelled_cp = [cp for cp in store.list_checkpoints() if cp.state == LifecycleState.CANCELLED]
    assert len(cancelled_cp) == 1

    # 4. Restart recovery marks stale unfinished probes FAILED without replaying probes.
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    stale_id = uuid4()
    wait_id = uuid4()
    fresh_id = uuid4()
    store.save_checkpoint(
        OrchestrationCheckpoint(
            investigation_id=stale_id,
            correlation_id=uuid4(),
            state=LifecycleState.EXECUTING,
            iteration=1,
            intent=Intent.OVERVIEW,
            updated_at=now - timedelta(minutes=6),
        )
    )
    store.save_checkpoint(
        OrchestrationCheckpoint(
            investigation_id=wait_id,
            correlation_id=uuid4(),
            state=LifecycleState.WAITING_FOR_APPROVAL,
            iteration=1,
            intent=Intent.DISCOVERY,
            updated_at=now - timedelta(minutes=10),
        )
    )
    store.save_checkpoint(
        OrchestrationCheckpoint(
            investigation_id=fresh_id,
            correlation_id=uuid4(),
            state=LifecycleState.EXECUTING,
            iteration=1,
            intent=Intent.OVERVIEW,
            updated_at=now - timedelta(minutes=1),
        )
    )
    recovered = orchestrator.recover_unfinished(now=now)
    assert [cp.investigation_id for cp in recovered] == [stale_id]
    assert store.load_checkpoint(stale_id) is not None
    assert store.load_checkpoint(stale_id).state == LifecycleState.FAILED  # type: ignore[union-attr]
    assert store.load_checkpoint(wait_id).state == LifecycleState.WAITING_FOR_APPROVAL  # type: ignore[union-attr]
    assert store.load_checkpoint(fresh_id).state == LifecycleState.EXECUTING  # type: ignore[union-attr]

    # 5. Emergency stop prevents orchestration start.
    gw.policy.trip_emergency_stop()
    with pytest.raises(EmergencyStopError):
        await orchestrator.run("Network health", step_runner=sim_runner)

    # Test SupervisorAgent.handle(), PlannerAgent.handle(), and WAITING_FOR_APPROVAL flow.
    sup = SupervisorAgent(gw)
    pln = PlannerAgent(settings)
    gw.policy.clear_emergency_stop()
    ctx = AgentContext(investigation_id=uuid4(), correlation_id=uuid4())
    sup_msg = AgentMessage(
        investigation_id=ctx.investigation_id,
        correlation_id=ctx.correlation_id,
        sender=AgentRole.SUPERVISOR,
        recipient=AgentRole.SUPERVISOR,
        message_type=MessageType.TASK_REQUEST,
        payload={"objective": "Check DNS"},
    )
    (to_planner,) = await sup.handle(sup_msg, ctx)
    assert to_planner.recipient == AgentRole.PLANNER and to_planner.payload["intent"] == "dns"
    (plan_reply,) = await pln.handle(to_planner, ctx)
    assert plan_reply.recipient == AgentRole.SUPERVISOR

    async def approval_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        if tool == ToolName.ROUTE:
            return ToolResult(tool="route", status="approval_required", error="needs approval")
        return ToolResult(tool=tool.value, status="ok", data={"ok": True})

    approval_res = await orchestrator.run("Network health", step_runner=approval_runner)
    assert approval_res.state == LifecycleState.WAITING_FOR_APPROVAL
    assert approval_res.escalated_to_user is True
