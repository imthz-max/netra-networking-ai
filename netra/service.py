"""Single application boundary uniting Gateway, Store, Database, Orchestrator, and Scheduler."""

import asyncio
from collections.abc import Mapping
from pathlib import Path
from uuid import UUID

from netra.audit import Event, Reason
from netra.config import Settings
from netra.core.event_bus import EventBus
from netra.core.orchestrator import OrchestrationResult, Orchestrator
from netra.core.task_manager import StepRunner
from netra.database import Database, InvestigationRepository
from netra.evaluation import (
    CapabilityReport,
    Evaluation,
    apply_historical_benchmarks_to_router,
    calibrate_router_from_benchmarks,
    evaluate,
)
from netra.investigation import Investigation, Report, Runner
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.memory import (
    BaselineHistoryMemory,
    EpisodicMemory,
    ModelPerformanceMemory,
    ProceduralMemory,
    SemanticMemory,
    Store,
    WorkingMemory,
)
from netra.monitoring import MonitoringScheduler
from netra.schemas import AuditEventRecord, ModelEvaluationRecord, ProviderUsageRecord
from netra.simulations import Scenario, Simulation
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


class Service:
    """Unified application service coordinating investigations, persistence, and monitoring."""

    def __init__(self, settings: Settings, data_dir: Path) -> None:
        self.gateway = Gateway(settings, data_dir=data_dir)
        self.store = Store(data_dir)
        self.db = Database(data_dir)
        self.bus = EventBus()
        self.repository = InvestigationRepository(self.db)
        self.working = WorkingMemory(self.db)
        self.episodic = EpisodicMemory(self.db)
        self.semantic = SemanticMemory(self.db)
        self.procedural = ProceduralMemory(self.db)
        self.model_perf = ModelPerformanceMemory(self.db)
        apply_historical_benchmarks_to_router(self.gateway, self.model_perf)
        self.baselines = BaselineHistoryMemory(self.db)
        self._executor = Executor(settings.targets, policy=self.gateway.policy)
        self.orchestrator = Orchestrator(
            self.gateway,
            self._executor,
            bus=self.bus,
            checkpoints=self.working.checkpoint_store,
        )
        self.scheduler = MonitoringScheduler(
            settings,
            self._executor,
            db=self.db,
            bus=self.bus,
            orchestrator=self.orchestrator,
        )
        self._lock = asyncio.Lock()

    def close(self) -> None:
        self.store.close()
        self.db.close()

    async def investigate(
        self, objective: str | Intent, *, simulation: Runner | None = None
    ) -> Report:
        """Baseline investigation entry preserved for legacy CLI, API, and monitor callers."""
        if self._lock.locked():
            raise RuntimeError("An investigation is already active")
        async with self._lock:
            job = Investigation(
                self.gateway,
                self._executor if simulation is None else simulation,
                simulated=simulation is not None,
                publish=self.store.publish,
            )
            report = await job.run(objective)
            self.store.save(report)
            return report

    async def investigate_autonomous(
        self,
        objective: str | Intent,
        *,
        step_runner: StepRunner | None = None,
        simulated: bool = False,
        approvals: Mapping[UUID, UUID] | None = None,
    ) -> OrchestrationResult:
        """Run the full multi-agent Phase 3-5 orchestrator and persist Phase 6 records."""
        if self._lock.locked():
            raise RuntimeError("An investigation is already active")
        async with self._lock:
            orch = (
                Orchestrator(
                    self.gateway,
                    self._executor,
                    bus=self.bus,
                    checkpoints=self.working.checkpoint_store,
                    simulated=True,
                )
                if simulated
                else self.orchestrator
            )
            result = await orch.run(
                objective,
                step_runner=step_runner,
                approvals=approvals,
            )
            self.repository.save_orchestration_result(result)
            self.repository.enforce_storage_budget(
                self.gateway.settings.limits.max_stored_evidence_mb
            )
            self.repository.record_audit_event(
                AuditEventRecord(
                    event=Event.SUCCESS,
                    component="orchestrator",
                    investigation_id=result.investigation_id,
                )
            )
            return result

    async def simulate_autonomous(self, scenario: Scenario) -> OrchestrationResult:
        """Run a multi-agent scenario simulation backed by deterministic simulated tools."""
        sim = Simulation(scenario)

        async def _sim_runner(
            tool: ToolName, _params: Mapping[str, object], _approval: UUID | None
        ) -> ToolResult:
            from netra.tools.contracts import Tool

            tool_map = {
                ToolName.INTERFACES: Tool.INTERFACES,
                ToolName.ROUTE: Tool.ROUTE,
                ToolName.DNS: Tool.DNS,
                ToolName.TCP: Tool.TCP,
            }
            mapped = tool_map.get(tool)
            if mapped is None:
                return ToolResult(tool=tool.value, status="ok", simulated=True, data={"ok": True})
            ev = await sim.execute(mapped)
            if ev.status != "ok" or ev.metrics is None:
                return ToolResult(
                    tool=tool.value,
                    status=ev.status,
                    error=f"Simulated {ev.status}",
                    simulated=True,
                )
            payload = ev.metrics.model_dump(exclude_none=True)
            if tool == ToolName.ROUTE and payload.get("default_route"):
                payload["gateway_ip"] = "192.168.1.1"
            if tool == ToolName.DNS:
                payload["hostname"] = "app.example.test"
            if tool == ToolName.TCP:
                payload["host"] = "10.0.0.10"
                payload["port"] = 443
            return ToolResult(tool=tool.value, status="ok", data=payload, simulated=True)

        return await self.investigate_autonomous(
            Intent.OVERVIEW, step_runner=_sim_runner, simulated=True
        )

    async def run_evaluation(self, *, held_out: bool = True) -> Evaluation:
        """Evaluate gateway routing and persist benchmark metrics into ModelPerformanceMemory."""
        report = await evaluate(self.gateway, held_out=held_out)
        for score in report.scores:
            ratio = (score.correct / score.answered) if score.answered > 0 else 0.0
            json_ok = (score.answered / report.total) if report.total > 0 else 1.0
            self.model_perf.record_evaluation(
                ModelEvaluationRecord(
                    provider=score.engine,
                    model_id=score.engine,
                    dataset="netra_classification",
                    split="held_out" if held_out else "development",
                    accuracy=round(ratio, 4),
                    json_compliance=round(json_ok, 4),
                    mean_latency_ms=score.mean_route_ms,
                )
            )
        return report

    async def run_capability_benchmark(self, *, held_out: bool = True) -> CapabilityReport:
        """Execute 16-category capability benchmark and calibrate ModelRouter weights."""
        return await calibrate_router_from_benchmarks(
            self.gateway, memory=self.model_perf, held_out=held_out
        )

    def record_usage_snapshot(self, usage: ProviderUsageRecord) -> None:
        self.model_perf.record_usage(usage)

    def emergency_stop(self, *, active: bool) -> bool:
        if active:
            self.gateway.policy.trip_emergency_stop()
            self.scheduler.pause()
            self.repository.record_audit_event(
                AuditEventRecord(
                    event=Event.EMERGENCY_STOP,
                    reason=Reason.EMERGENCY_STOP,
                    component="policy",
                )
            )
        else:
            self.gateway.policy.clear_emergency_stop()
            self.scheduler.resume()
        return self.gateway.policy.emergency_stopped
