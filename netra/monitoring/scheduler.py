"""Periodic monitoring scheduler with asyncio loop and optional APScheduler backend."""

import asyncio
import contextlib
import importlib
import importlib.util
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field

from netra.audit import AuditComponent, Event, Reason, audit
from netra.config import Contract, Settings
from netra.core.event_bus import EventBus
from netra.core.exceptions import EmergencyStopError
from netra.core.orchestrator import Orchestrator
from netra.core.task_manager import StepRunner
from netra.database.repositories import InvestigationRepository
from netra.database.session import Database
from netra.monitoring.anomaly_detector import AnomalyDetector, MonitoringCycleReport
from netra.monitoring.collector import TelemetryCollector
from netra.monitoring.correlation import CorrelatedIncident, IncidentCorrelator
from netra.tools.executor import Executor


class SchedulerStatus(Contract):
    """Observable status of the autonomous monitoring loop."""

    running: bool
    paused: bool
    backend: Literal["asyncio", "apscheduler"]
    interval_seconds: int = Field(ge=1)
    cycles_completed: int = Field(ge=0)
    anomalies_detected: int = Field(ge=0)
    investigations_triggered: int = Field(ge=0)
    last_run_at: AwareDatetime | None = None
    last_error: str | None = None


class MonitoringCycleOutcome(Contract):
    """Combined cycle output including raw report, correlated incidents, and triggers."""

    cycle: MonitoringCycleReport
    correlated_incidents: tuple[CorrelatedIncident, ...] = ()
    triggered_investigation_ids: tuple[UUID, ...] = ()


class MonitoringScheduler:
    """Schedules Layer 0 monitoring ticks cleanly on asyncio or optional APScheduler."""

    def __init__(
        self,
        settings: Settings,
        executor: Executor,
        *,
        db: Database | None = None,
        bus: EventBus | None = None,
        orchestrator: Orchestrator | None = None,
        auto_investigate: bool = False,
        known_hosts: tuple[str, ...] = (),
        interval_seconds: int | None = None,
        backend: Literal["auto", "asyncio", "apscheduler"] = "auto",
        on_cycle: Callable[[MonitoringCycleOutcome], None] | None = None,
        simulated: bool = False,
    ) -> None:
        self._settings = settings
        self._executor = executor
        self._db = db
        self._repo = InvestigationRepository(db) if db is not None else None
        self._bus = bus
        self._orchestrator = orchestrator
        self._auto_investigate = auto_investigate
        self._interval = interval_seconds or settings.limits.monitoring_interval_seconds
        if self._interval < 1:
            raise ValueError("interval_seconds must be at least 1")

        has_aps = importlib.util.find_spec("apscheduler") is not None
        if backend == "apscheduler" and not has_aps:
            raise RuntimeError("APScheduler requested but 'apscheduler' is not installed")
        self._backend: Literal["asyncio", "apscheduler"] = (
            "apscheduler"
            if (backend == "apscheduler" or (backend == "auto" and has_aps))
            else "asyncio"
        )
        self._on_cycle = on_cycle
        self.simulated = simulated

        self.collector = TelemetryCollector(settings, executor, db=db, simulated=simulated)
        self.detector = AnomalyDetector(
            settings,
            db=db,
            bus=bus,
            known_hosts=known_hosts,
            simulated=simulated,
        )
        self.correlator = IncidentCorrelator(
            db=db,
            bus=bus,
            alerts=settings.alerts,
        )

        self._run_lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._aps_scheduler: Any | None = None
        self._running = False
        self._paused = False
        self._cycles_completed = 0
        self._anomalies_detected = 0
        self._investigations_triggered = 0
        self._last_run_at: datetime | None = None
        self._last_error: str | None = None

    @property
    def backend(self) -> Literal["asyncio", "apscheduler"]:
        return self._backend

    def status(self) -> SchedulerStatus:
        return SchedulerStatus(
            running=self._running,
            paused=self._paused,
            backend=self._backend,
            interval_seconds=self._interval,
            cycles_completed=self._cycles_completed,
            anomalies_detected=self._anomalies_detected,
            investigations_triggered=self._investigations_triggered,
            last_run_at=self._last_run_at,
            last_error=self._last_error,
        )

    async def run_once(
        self,
        *,
        step_runner: StepRunner | None = None,
        now: datetime | None = None,
    ) -> MonitoringCycleOutcome:
        """Execute a single serialized monitoring -> detection -> correlation cycle."""
        async with self._run_lock:
            ts = (now or datetime.now(UTC)).astimezone(UTC)
            snapshot = await self.collector.collect(step_runner=step_runner, now=ts)
            cycle = await self.detector.evaluate(snapshot)
            if cycle.resolved_codes:
                self.correlator.resolve_clusters(cycle.resolved_codes, simulated=self.simulated)
            correlated = await self.correlator.correlate(cycle.new_anomalies, now=ts)

            triggered_ids: list[UUID] = []
            if self._auto_investigate and self._orchestrator is not None:
                for inc in correlated:
                    if not self.correlator.should_trigger_investigation(inc, now=ts):
                        continue
                    try:
                        result = await self._orchestrator.run(
                            inc.suggested_intent,
                            step_runner=step_runner,
                        )
                        if self._repo is not None:
                            self._repo.save_orchestration_result(
                                result, incident_id=inc.incident_id
                            )
                        self.correlator.mark_triggered(inc.cluster, simulated=self.simulated, at=ts)
                        triggered_ids.append(result.investigation_id)
                        self._investigations_triggered += 1
                    except EmergencyStopError:
                        raise
                    except Exception as exc:
                        self._last_error = f"Autonomous investigation error: {type(exc).__name__}"
                        audit(
                            Event.DISABLED,
                            reason=Reason.UNAVAILABLE,
                            component=AuditComponent.MONITOR,
                        )

            self._cycles_completed += 1
            self._anomalies_detected += len(cycle.new_anomalies)
            self._last_run_at = ts
            self._last_error = None
            outcome = MonitoringCycleOutcome(
                cycle=cycle,
                correlated_incidents=correlated,
                triggered_investigation_ids=tuple(triggered_ids),
            )
            if self._on_cycle is not None:
                self._on_cycle(outcome)
            return outcome

    async def _tick_safe(self) -> None:
        if self._paused:
            return
        try:
            await self.run_once()
        except EmergencyStopError:
            self._paused = True
            self._last_error = "Emergency stop halted monitoring"
            audit(Event.DISABLED, reason=Reason.EMERGENCY_STOP, component=AuditComponent.MONITOR)
        except Exception as exc:
            self._last_error = f"Monitoring tick error: {type(exc).__name__}"
            audit(Event.DISABLED, reason=Reason.UNAVAILABLE, component=AuditComponent.MONITOR)

    async def _asyncio_loop(self) -> None:
        while self._running:
            await self._tick_safe()
            await asyncio.sleep(self._interval)

    def start(self) -> None:
        """Start background monitoring without blocking caller."""
        if self._running:
            return
        self._running = True
        self._paused = False
        if self._backend == "apscheduler":
            mod = importlib.import_module("apscheduler.schedulers.asyncio")
            sched = mod.AsyncIOScheduler()
            sched.add_job(
                self._tick_safe,
                "interval",
                seconds=self._interval,
                id="netra_monitor_tick",
                replace_existing=True,
                max_instances=1,
            )
            sched.start()
            self._aps_scheduler = sched
            return
        self._task = asyncio.create_task(self._asyncio_loop())

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        if not self._executor.policy.emergency_stopped:
            self._paused = False

    async def stop(self) -> None:
        """Gracefully stop background tasks or APScheduler."""
        self._running = False
        if self._aps_scheduler is not None:
            self._aps_scheduler.shutdown(wait=False)
            self._aps_scheduler = None
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
