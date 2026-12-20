"""Layer 0 statistical & threshold anomaly detector with duplicate suppression."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.config import Contract, Settings
from netra.core.event_bus import BusEvent, EventBus
from netra.database.session import Database
from netra.memory.baseline_store import BaselineHistoryMemory
from netra.monitoring.baseline import PersistedBaselineTracker
from netra.monitoring.collector import TelemetrySnapshot
from netra.policies.permissions import is_authorized_target
from netra.schemas.common import LifecycleState, Severity
from netra.schemas.network import AnomalyEvent, BaselineSnapshot

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.CRITICAL: 2,
}


class MonitoringCycleReport(Contract):
    """Structured output of one deterministic monitoring evaluation cycle."""

    cycle_id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    snapshot: TelemetrySnapshot
    baselines: tuple[BaselineSnapshot, ...] = ()
    detected_anomalies: tuple[AnomalyEvent, ...] = ()
    new_anomalies: tuple[AnomalyEvent, ...] = ()
    suppressed_codes: tuple[str, ...] = ()
    resolved_codes: tuple[str, ...] = ()
    simulated: bool = False


class AnomalyDetector:
    """Evaluates TelemetrySnapshots statistically without invoking LLMs."""

    def __init__(
        self,
        settings: Settings,
        *,
        db: Database | None = None,
        bus: EventBus | None = None,
        known_hosts: tuple[str, ...] = (),
        suppression_cooldown: timedelta = timedelta(minutes=10),
        simulated: bool = False,
    ) -> None:
        self._settings = settings
        self._memory = BaselineHistoryMemory(db) if db is not None else None
        self._bus = bus
        self._known_hosts = set(known_hosts)
        self._cooldown = suppression_cooldown
        self.simulated = simulated
        self.baselines = PersistedBaselineTracker(db=db, scope="host", simulated=simulated)
        self._previous_default_route: bool | None = None
        self._active: dict[str, datetime] = {}

    async def evaluate(self, snapshot: TelemetrySnapshot) -> MonitoringCycleReport:
        """Analyze one TelemetrySnapshot, suppress duplicates, persist, and publish BusEvents."""
        if snapshot.simulated != self.simulated:
            raise ValueError("Cannot mix live and simulated monitoring streams")

        ts = snapshot.timestamp.astimezone(UTC)
        tool_ids = {res.tool: res.id for res in snapshot.results if res.status == "ok"}
        m = snapshot.metrics
        detected: list[AnomalyEvent] = []

        # Continuous metrics updated statistically via rolling median + MAD baselines.
        if "throughput_bps" in m:
            spike, snap = self.baselines.observe(
                "throughput_bps", m["throughput_bps"], timestamp=ts
            )
            if spike:
                detected.append(
                    AnomalyEvent(
                        timestamp=ts,
                        metric="traffic_spike",
                        observed_value=m["throughput_bps"],
                        baseline_value=snap.median_value,
                        severity=Severity.WARNING,
                        summary="Aggregate throughput exceeded recent rolling baseline.",
                        evidence_id=tool_ids.get("interfaces"),
                        simulated=self.simulated,
                    )
                )

        if "dns_ms" in m:
            spike, snap = self.baselines.observe("dns_ms", m["dns_ms"], timestamp=ts)
            if spike or m["dns_ms"] >= 500.0:
                detected.append(
                    AnomalyEvent(
                        timestamp=ts,
                        metric="dns_latency_spike",
                        observed_value=m["dns_ms"],
                        baseline_value=snap.median_value,
                        severity=Severity.WARNING,
                        summary=f"DNS resolution latency elevated at {m['dns_ms']:.1f} ms.",
                        evidence_id=tool_ids.get("dns"),
                        simulated=self.simulated,
                    )
                )

        if "tcp_latency_ms" in m:
            spike, snap = self.baselines.observe(
                "tcp_latency_ms", m["tcp_latency_ms"], timestamp=ts
            )
            if spike or m["tcp_latency_ms"] >= 250.0:
                detected.append(
                    AnomalyEvent(
                        timestamp=ts,
                        metric="tcp_latency_spike",
                        observed_value=m["tcp_latency_ms"],
                        baseline_value=snap.median_value,
                        severity=Severity.WARNING,
                        summary=f"TCP latency elevated at {m['tcp_latency_ms']:.1f} ms.",
                        evidence_id=tool_ids.get("tcp"),
                        simulated=self.simulated,
                    )
                )

        if "ping_avg_ms" in m:
            spike, snap = self.baselines.observe("ping_avg_ms", m["ping_avg_ms"], timestamp=ts)
            if spike or m["ping_avg_ms"] >= 150.0:
                detected.append(
                    AnomalyEvent(
                        timestamp=ts,
                        metric="ping_latency_spike",
                        observed_value=m["ping_avg_ms"],
                        baseline_value=snap.median_value,
                        severity=Severity.WARNING,
                        summary=f"ICMP average RTT elevated at {m['ping_avg_ms']:.1f} ms.",
                        evidence_id=tool_ids.get("ping"),
                        simulated=self.simulated,
                    )
                )

        if "jitter_ms" in m:
            spike, snap = self.baselines.observe("jitter_ms", m["jitter_ms"], timestamp=ts)
            if spike or m["jitter_ms"] >= 30.0:
                detected.append(
                    AnomalyEvent(
                        timestamp=ts,
                        metric="jitter_spike",
                        observed_value=m["jitter_ms"],
                        baseline_value=snap.median_value,
                        severity=Severity.WARNING,
                        summary=f"ICMP RTT jitter elevated at {m['jitter_ms']:.1f} ms.",
                        evidence_id=tool_ids.get("ping"),
                        simulated=self.simulated,
                    )
                )

        # Deterministic binary/threshold checks.
        if m.get("interfaces_up") == 0.0:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="interfaces_down",
                    observed_value=0.0,
                    baseline_value=1.0,
                    severity=Severity.CRITICAL,
                    summary="No active non-loopback network interfaces observed.",
                    evidence_id=tool_ids.get("interfaces"),
                    simulated=self.simulated,
                )
            )

        err_drops = m.get("interface_errors", 0.0) + m.get("interface_drops", 0.0)
        if err_drops > 0.0:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="interface_errors_drops",
                    observed_value=err_drops,
                    baseline_value=0.0,
                    severity=Severity.WARNING,
                    summary=f"Interfaces recorded {int(err_drops)} errors/drops.",
                    evidence_id=tool_ids.get("interfaces"),
                    simulated=self.simulated,
                )
            )

        if snapshot.default_route is False:
            lost = self._previous_default_route is True or "route_lost" in self._active
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="route_lost" if lost else "no_default_route",
                    observed_value=0.0,
                    baseline_value=1.0,
                    severity=Severity.CRITICAL if lost else Severity.WARNING,
                    summary=(
                        "Previously observed IPv4 default route disappeared."
                        if lost
                        else "No IPv4 default gateway route is present."
                    ),
                    evidence_id=tool_ids.get("route"),
                    simulated=self.simulated,
                )
            )
        if snapshot.default_route is not None:
            self._previous_default_route = snapshot.default_route

        if m.get("dns_resolved") == 0.0:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="dns_failure",
                    observed_value=0.0,
                    baseline_value=1.0,
                    severity=Severity.WARNING,
                    summary="Authorized hostname failed DNS resolution.",
                    evidence_id=tool_ids.get("dns"),
                    simulated=self.simulated,
                )
            )

        if m.get("tcp_connected") == 0.0:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="tcp_refused",
                    observed_value=0.0,
                    baseline_value=1.0,
                    severity=Severity.WARNING,
                    summary="Authorized TCP endpoint refused connection.",
                    evidence_id=tool_ids.get("tcp"),
                    simulated=self.simulated,
                )
            )

        loss = m.get("packet_loss_pct", 0.0)
        if loss >= 100.0:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="icmp_unreachable",
                    observed_value=loss,
                    baseline_value=0.0,
                    severity=Severity.CRITICAL,
                    summary="Authorized host failed ICMP echo check (100% loss).",
                    evidence_id=tool_ids.get("ping"),
                    simulated=self.simulated,
                )
            )
        elif loss > 0.0:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="packet_loss",
                    observed_value=loss,
                    baseline_value=0.0,
                    severity=Severity.WARNING,
                    summary=f"ICMP packet loss detected at {loss:.1f}%.",
                    evidence_id=tool_ids.get("ping"),
                    simulated=self.simulated,
                )
            )

        unexpected = [
            ip
            for ip in snapshot.observed_ips
            if ip != "127.0.0.1"
            and ip not in self._known_hosts
            and not is_authorized_target(ip, self._settings.authorization, self._settings.targets)
        ]
        if unexpected:
            detected.append(
                AnomalyEvent(
                    timestamp=ts,
                    metric="unexpected_device",
                    observed_value=float(len(unexpected)),
                    baseline_value=0.0,
                    severity=Severity.WARNING,
                    summary=f"Observed {len(unexpected)} unrecognized neighbor IP(s).",
                    evidence_id=tool_ids.get("arp"),
                    simulated=self.simulated,
                )
            )

        # Duplicate alert suppression & recovery tracking.
        current_codes = {ev.metric for ev in detected}
        resolved_codes = tuple(sorted(set(self._active) - current_codes))
        for code in resolved_codes:
            self._active.pop(code, None)

        suppress = self._settings.alerts.suppress_duplicates
        new_anomalies: list[AnomalyEvent] = []
        suppressed_codes: list[str] = []
        for ev in detected:
            prev_ts = self._active.get(ev.metric)
            if suppress and prev_ts is not None and (ts - prev_ts) < self._cooldown:
                suppressed_codes.append(ev.metric)
                continue
            self._active[ev.metric] = ts
            new_anomalies.append(ev)
            if self._memory is not None:
                self._memory.save_anomaly(ev)

        min_rank = _SEVERITY_ORDER[Severity(self._settings.alerts.min_severity)]
        if self._bus is not None:
            corr_id = uuid4()
            for ev in new_anomalies:
                if _SEVERITY_ORDER[ev.severity] >= min_rank:
                    await self._bus.publish(
                        BusEvent(
                            investigation_id=snapshot.id,
                            correlation_id=corr_id,
                            event_type="monitoring.anomaly",
                            state=LifecycleState.ANOMALY_DETECTED,
                            evidence_ids=(ev.evidence_id,) if ev.evidence_id else (),
                            summary=ev.summary,
                        )
                    )
            if resolved_codes:
                await self._bus.publish(
                    BusEvent(
                        investigation_id=snapshot.id,
                        correlation_id=corr_id,
                        event_type="monitoring.recovered",
                        state=LifecycleState.OBSERVING,
                        summary=f"Recovered: {', '.join(resolved_codes)}",
                    )
                )

        return MonitoringCycleReport(
            timestamp=ts,
            snapshot=snapshot,
            baselines=self.baselines.snapshots(),
            detected_anomalies=tuple(detected),
            new_anomalies=tuple(new_anomalies),
            suppressed_codes=tuple(suppressed_codes),
            resolved_codes=resolved_codes,
            simulated=self.simulated,
        )
