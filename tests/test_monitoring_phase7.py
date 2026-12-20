import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from netra.config import Settings
from netra.core.event_bus import EventBus
from netra.core.exceptions import EmergencyStopError
from netra.core.orchestrator import Orchestrator
from netra.database import Database, InvestigationRepository
from netra.llm.gateway import Gateway
from netra.memory import BaselineHistoryMemory
from netra.monitoring import (
    AnomalyDetector,
    IncidentCorrelator,
    MonitoringScheduler,
    PersistedBaselineTracker,
    RollingBaseline,
    TelemetryCollector,
)
from netra.schemas import Severity
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


def test_persisted_baseline_warmup_restart_and_stream_isolation(tmp_path: Path) -> None:
    db = Database(tmp_path)
    tracker = PersistedBaselineTracker(db=db, scope="host", simulated=True)
    base_ts = datetime(2026, 12, 20, 0, 0, tzinfo=UTC)

    # Warmup (<5 samples) never alerts even on noisy sample, then steady window settles.
    for i, val in enumerate([10.0, 12.0, 11.0, 10.5, 11.5, 11.0]):
        spike, snap = tracker.observe("dns_ms", val, timestamp=base_ts + timedelta(seconds=i))
        assert not spike
        assert snap.sample_count == i + 1

    # Simulated restart: new tracker loads persisted median/MAD before new 5-tick warmup!
    tracker_restarted = PersistedBaselineTracker(db=db, scope="host", simulated=True)
    reloaded = tracker_restarted.get("dns_ms")
    assert reloaded.sample_count == 6
    assert reloaded.median_value is not None

    spike_after_restart, _ = tracker_restarted.observe(
        "dns_ms", 250.0, timestamp=base_ts + timedelta(seconds=60)
    )
    assert spike_after_restart is True

    # Invalid values & mixed live/sim baselines fail cleanly.
    rb = RollingBaseline("dns_ms", simulated=False)
    for bad in (-1.0, float("nan"), True):
        with pytest.raises(ValueError):
            rb.observe(bad)
    with pytest.raises(ValueError):
        RollingBaseline("dns_ms", simulated=False, initial=reloaded.snapshot())
    db.close()


async def test_collector_detector_suppression_correlation_and_no_llm_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(tmp_path)
    bus = EventBus()
    settings = Settings.model_validate(
        {
            "targets": {
                "dns_name": "app.example.test",
                "service_ip": "10.0.0.10",
                "service_port": 443,
            },
            "authorization": {"allowed_hosts": ["192.168.1.1"]},
            "alerts": {"min_severity": "warning", "suppress_duplicates": True},
        }
    )
    gw = Gateway(settings, data_dir=tmp_path)
    # Routine monitoring must NEVER invoke Gateway LLM methods.
    monkeypatch.setattr(gw, "classify", AsyncMock(side_effect=AssertionError("LLM called")))
    monkeypatch.setattr(gw, "complete", AsyncMock(side_effect=AssertionError("LLM called")))

    executor = Executor(settings.targets, policy=gw.policy)
    collector = TelemetryCollector(settings, executor, db=db, simulated=True)
    detector = AnomalyDetector(
        settings, db=db, bus=bus, known_hosts=("192.168.1.1",), simulated=True
    )
    correlator = IncidentCorrelator(db=db, bus=bus, alerts=settings.alerts)

    tick = 0
    fault_mode = False

    async def sim_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        nonlocal tick, fault_mode
        ts = datetime(2026, 12, 20, 1, 0, tzinfo=UTC) + timedelta(seconds=tick * 10)
        if tool == ToolName.INTERFACES:
            # Steady 8 kbps across ticks 0..6 (10_000 bytes/10s), then 8 Mbps spike on fault.
            extra_bytes = 10_000_000 if fault_mode else 0
            return ToolResult(
                tool="interfaces",
                status="ok",
                timestamp=ts,
                simulated=True,
                data={
                    "interfaces_up": 1,
                    "interfaces_total": 1,
                    "bytes_sent": tick * 5_000,
                    "bytes_received": tick * 5_000 + extra_bytes,
                    "errors_in": 0,
                    "errors_out": 0,
                    "drops_in": 2 if fault_mode else 0,
                    "drops_out": 0,
                },
            )
        if tool == ToolName.ROUTE:
            return ToolResult(
                tool="route",
                status="ok",
                timestamp=ts,
                simulated=True,
                data={"default_route": not fault_mode, "gateway_ip": "192.168.1.1"},
            )
        if tool == ToolName.DNS:
            return ToolResult(
                tool="dns",
                status="ok",
                timestamp=ts,
                simulated=True,
                data={"hostname": "app.example.test", "resolved": not fault_mode, "dns_ms": 12.0},
            )
        if tool == ToolName.TCP:
            return ToolResult(
                tool="tcp",
                status="ok",
                timestamp=ts,
                simulated=True,
                data={
                    "host": "10.0.0.10",
                    "port": 443,
                    "connected": True,
                    "latency_ms": 20.0,
                },
            )
        if tool == ToolName.PING:
            return ToolResult(
                tool="ping",
                status="ok",
                timestamp=ts,
                simulated=True,
                data={
                    "target": "192.168.1.1",
                    "metrics": {
                        "transmitted": 2,
                        "received": 2,
                        "packet_loss_pct": 0.0,
                        "avg_ms": 4.0,
                        "jitter_ms": 1.0,
                    },
                },
            )
        if tool == ToolName.ARP:
            neighbors = [{"ip_address": "192.168.1.1", "complete": True}]
            if fault_mode:
                neighbors.append({"ip_address": "192.168.1.99", "complete": True})
            return ToolResult(
                tool="arp",
                status="ok",
                timestamp=ts,
                simulated=True,
                data={"neighbors": neighbors},
            )
        return ToolResult(
            tool=tool.value, status="ok", timestamp=ts, simulated=True, data={"total_sockets": 4}
        )

    # 7 warmup cycles keep network healthy and build median baselines.
    for i in range(7):
        tick = i
        snap = await collector.collect(
            step_runner=sim_runner,
            now=datetime(2026, 12, 20, 1, 0, tzinfo=UTC) + timedelta(seconds=tick * 10),
        )
        rep = await detector.evaluate(snap)
        assert not rep.new_anomalies

    # Fault cycle: route lost (CRITICAL), traffic spike, drops, DNS fail, unexpected ARP neighbor.
    fault_mode = True
    tick = 7
    snap_fault = await collector.collect(
        step_runner=sim_runner,
        now=datetime(2026, 12, 20, 1, 0, tzinfo=UTC) + timedelta(seconds=70),
    )
    rep_fault = await detector.evaluate(snap_fault)
    new_metrics = {a.metric for a in rep_fault.new_anomalies}
    assert {"route_lost", "traffic_spike", "dns_failure", "unexpected_device"}.issubset(new_metrics)
    incidents = await correlator.correlate(rep_fault.new_anomalies, now=snap_fault.timestamp)
    assert len(incidents) == 4
    congestion_inc = next(inc for inc in incidents if inc.cluster == "transport_congestion")
    assert {"traffic_spike", "interface_errors_drops"}.issubset(set(congestion_inc.metrics))
    gateway_inc = next(inc for inc in incidents if inc.cluster == "gateway_path")
    assert gateway_inc.severity == Severity.CRITICAL
    assert correlator.should_trigger_investigation(gateway_inc, now=snap_fault.timestamp)
    correlator.mark_triggered("gateway_path", simulated=True, at=snap_fault.timestamp)
    assert not correlator.should_trigger_investigation(
        gateway_inc, now=snap_fault.timestamp + timedelta(seconds=10)
    )

    # Repeat fault immediately -> duplicate suppression prevents redundant alerts/DB anomaly rows!
    tick = 8
    snap_dup = await collector.collect(
        step_runner=sim_runner,
        now=datetime(2026, 12, 20, 1, 0, tzinfo=UTC) + timedelta(seconds=80),
    )
    rep_dup = await detector.evaluate(snap_dup)
    assert not rep_dup.new_anomalies
    assert "route_lost" in rep_dup.suppressed_codes
    correlator.resolve_clusters(rep_dup.resolved_codes, simulated=True)

    # Recovery tick clears active alerts and closes correlated incidents.
    fault_mode = False
    tick = 9
    snap_rec = await collector.collect(
        step_runner=sim_runner,
        now=datetime(2026, 12, 20, 1, 0, tzinfo=UTC) + timedelta(seconds=90),
    )
    rep_rec = await detector.evaluate(snap_rec)
    assert "route_lost" in rep_rec.resolved_codes
    correlator.resolve_clusters(rep_rec.resolved_codes, simulated=True)
    assert not correlator.open_incidents()

    repo = InvestigationRepository(db)
    assert any(inc.status == "resolved" for inc in repo.list_incidents())
    hist = BaselineHistoryMemory(db)
    assert len(hist.list_anomalies()) >= 4
    assert len(hist.list_observations()) >= 10
    assert any(ev.event_type == "monitoring.recovered" for ev in bus.events_for(snap_rec.id))

    # Emergency stop blocks telemetry collection immediately.
    gw.policy.trip_emergency_stop()
    with pytest.raises(EmergencyStopError):
        await collector.collect(step_runner=sim_runner)
    db.close()


async def test_monitoring_scheduler_lifecycle_and_auto_investigation(tmp_path: Path) -> None:
    db = Database(tmp_path)
    bus = EventBus()
    settings = Settings.model_validate(
        {
            "targets": {"dns_name": "app.example.test"},
            "authorization": {"allowed_hosts": ["192.168.1.1"]},
            "limits": {"monitoring_interval_seconds": 10},
        }
    )
    gw = Gateway(settings, data_dir=tmp_path)
    executor = Executor(settings.targets, policy=gw.policy)
    orch = Orchestrator(gw, executor, bus=bus, simulated=True)

    with pytest.raises(RuntimeError, match="APScheduler"):
        MonitoringScheduler(settings, executor, backend="apscheduler")

    scheduler = MonitoringScheduler(
        settings,
        executor,
        db=db,
        bus=bus,
        orchestrator=orch,
        auto_investigate=True,
        interval_seconds=60,
        backend="asyncio",
        simulated=True,
    )
    assert scheduler.backend == "asyncio"

    first_tick = True

    async def runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        if tool == ToolName.INTERFACES:
            return ToolResult(
                tool="interfaces",
                status="ok",
                simulated=True,
                data={
                    "interfaces_up": 0 if first_tick else 1,
                    "interfaces_total": 1,
                    "bytes_sent": 100,
                    "bytes_received": 200,
                },
            )
        if tool == ToolName.ROUTE:
            return ToolResult(
                tool="route",
                status="ok",
                simulated=True,
                data={"default_route": True, "gateway_ip": "192.168.1.1"},
            )
        if tool == ToolName.DNS:
            return ToolResult(
                tool="dns",
                status="ok",
                simulated=True,
                data={"hostname": "app.example.test", "resolved": True, "dns_ms": 11.0},
            )
        if tool == ToolName.PING:
            return ToolResult(
                tool="ping",
                status="ok",
                simulated=True,
                data={
                    "target": "192.168.1.1",
                    "metrics": {
                        "transmitted": 2,
                        "received": 2,
                        "packet_loss_pct": 0.0,
                        "avg_ms": 3.0,
                    },
                },
            )
        return ToolResult(tool=tool.value, status="ok", simulated=True, data={"ok": True})

    # CRITICAL interfaces_down anomaly automatically triggers one bounded Orchestrator run!
    outcome = await scheduler.run_once(step_runner=runner)
    assert len(outcome.triggered_investigation_ids) == 1
    repo = InvestigationRepository(db)
    persisted = repo.get_investigation(outcome.triggered_investigation_ids[0])
    assert persisted is not None and persisted.decision is not None
    assert persisted.decision.severity == Severity.CRITICAL

    # Pause, resume, start, stop background loop cleanly.
    scheduler.start()
    await asyncio.sleep(0.02)
    scheduler.pause()
    assert scheduler.status().running is True
    assert scheduler.status().paused is True
    scheduler.resume()
    assert scheduler.status().paused is False
    await scheduler.stop()
    assert scheduler.status().running is False
    assert scheduler.status().cycles_completed >= 1
    db.close()
