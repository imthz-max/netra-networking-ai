"""Incident correlation, duplicate storm suppression, and autonomous investigation triggers."""

from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.config import AlertPreferences, Contract
from netra.core.event_bus import BusEvent, EventBus
from netra.database.models import AnomalyRow, IncidentRow
from netra.database.session import Database
from netra.llm.contracts import Intent
from netra.schemas.common import LifecycleState, Severity
from netra.schemas.network import AnomalyEvent

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.CRITICAL: 2,
}

_CLUSTER_BY_METRIC: Final[dict[str, tuple[str, Intent, str]]] = {
    "interfaces_down": ("gateway_path", Intent.CONNECTIVITY, "Local Link & Gateway Outage"),
    "route_lost": ("gateway_path", Intent.CONNECTIVITY, "IPv4 Default Gateway Loss"),
    "no_default_route": ("gateway_path", Intent.CONNECTIVITY, "Missing IPv4 Default Route"),
    "icmp_unreachable": ("gateway_path", Intent.CONNECTIVITY, "Host ICMP Unreachable"),
    "dns_failure": ("dns_resolution", Intent.DNS, "DNS Resolution Outage"),
    "dns_latency_spike": ("dns_resolution", Intent.DNS, "Elevated DNS Lookup Latency"),
    "traffic_spike": (
        "transport_congestion",
        Intent.PERFORMANCE,
        "Throughput Spike & Path Congestion",
    ),
    "tcp_latency_spike": (
        "transport_congestion",
        Intent.PERFORMANCE,
        "Transport Path Latency & Congestion",
    ),
    "ping_latency_spike": (
        "transport_congestion",
        Intent.PERFORMANCE,
        "Elevated Network RTT",
    ),
    "jitter_spike": ("transport_congestion", Intent.PERFORMANCE, "Elevated Network Jitter"),
    "packet_loss": ("transport_congestion", Intent.PERFORMANCE, "Path Packet Loss"),
    "interface_errors_drops": (
        "transport_congestion",
        Intent.PERFORMANCE,
        "Interface Frame Drops or Errors",
    ),
    "tcp_refused": ("transport_congestion", Intent.CONNECTIVITY, "TCP Service Connection Refusal"),
    "unexpected_device": (
        "defensive_inventory",
        Intent.SECURITY,
        "Unrecognized Neighbor Device Observed",
    ),
}


class CorrelatedIncident(Contract):
    """Incident group aggregating related anomalies across one correlation window."""

    incident_id: UUID = Field(default_factory=uuid4)
    cluster: str
    title: str
    suggested_intent: Intent
    severity: Severity
    metrics: tuple[str, ...]
    anomaly_ids: tuple[UUID, ...]
    evidence_ids: tuple[UUID, ...] = ()
    opened_at: AwareDatetime
    last_seen_at: AwareDatetime
    occurrence_count: int = 1
    triggered_investigation: bool = False
    last_triggered_at: AwareDatetime | None = None
    simulated: bool = False


class IncidentCorrelator:
    """Groups concurrent anomalies into single incidents and gates autonomous investigations."""

    def __init__(
        self,
        *,
        db: Database | None = None,
        bus: EventBus | None = None,
        alerts: AlertPreferences | None = None,
        correlation_window: timedelta = timedelta(minutes=5),
        investigation_cooldown: timedelta = timedelta(minutes=5),
    ) -> None:
        self._db = db
        self._bus = bus
        self._alerts = alerts or AlertPreferences()
        self._window = correlation_window
        self._cooldown = investigation_cooldown
        self._open_clusters: dict[tuple[str, bool], CorrelatedIncident] = {}

    def open_incidents(self) -> tuple[CorrelatedIncident, ...]:
        return tuple(self._open_clusters.values())

    def should_notify(self, incident: CorrelatedIncident) -> bool:
        min_sev = Severity(self._alerts.min_severity)
        return _SEVERITY_ORDER[incident.severity] >= _SEVERITY_ORDER[min_sev]

    def should_trigger_investigation(
        self, incident: CorrelatedIncident, *, now: datetime | None = None
    ) -> bool:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        latest = self._open_clusters.get((incident.cluster, incident.simulated), incident)
        severe = latest.severity == Severity.CRITICAL or len(latest.metrics) >= 2
        if not severe:
            return False
        return not (
            latest.last_triggered_at is not None
            and (current - latest.last_triggered_at) < self._cooldown
        )

    def mark_triggered(
        self, cluster: str, *, simulated: bool = False, at: datetime | None = None
    ) -> CorrelatedIncident | None:
        ts = (at or datetime.now(UTC)).astimezone(UTC)
        inc = self._open_clusters.get((cluster, simulated))
        if inc is not None:
            updated = inc.model_copy(
                update={"triggered_investigation": True, "last_triggered_at": ts}
            )
            self._open_clusters[(cluster, simulated)] = updated
            return updated
        return None

    def resolve_clusters(
        self, resolved_metrics: tuple[str, ...], *, simulated: bool = False
    ) -> None:
        """Remove recovered metrics from open incidents and close clusters once empty."""
        if not resolved_metrics:
            return
        resolved_set = set(resolved_metrics)
        to_close: list[tuple[str, bool]] = []
        updates: dict[tuple[str, bool], CorrelatedIncident] = {}
        for key, inc in self._open_clusters.items():
            if key[1] != simulated:
                continue
            remaining = tuple(m for m in inc.metrics if m not in resolved_set)
            if not remaining:
                to_close.append(key)
            elif len(remaining) != len(inc.metrics):
                updates[key] = inc.model_copy(update={"metrics": remaining})
        for key, updated in updates.items():
            self._open_clusters[key] = updated
        for key in to_close:
            inc = self._open_clusters.pop(key)
            if self._db is not None:
                with self._db.session(write=True) as sess:
                    row = sess.get(IncidentRow, inc.incident_id)
                    if row is not None and row.status != "resolved":
                        row.status = "resolved"
                        row.resolved_at = datetime.now(UTC)

    async def correlate(
        self,
        anomalies: tuple[AnomalyEvent, ...],
        *,
        now: datetime | None = None,
    ) -> tuple[CorrelatedIncident, ...]:
        """Cluster new AnomalyEvents into active or newly created CorrelatedIncidents."""
        if not anomalies:
            return ()
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        touched: dict[tuple[str, bool], CorrelatedIncident] = {}

        for ev in anomalies:
            cluster, intent, default_title = _CLUSTER_BY_METRIC.get(
                ev.metric, ("general", Intent.OVERVIEW, f"Network Anomaly ({ev.metric})")
            )
            key = (cluster, ev.simulated)
            existing = self._open_clusters.get(key)
            if existing is not None and (ts - existing.last_seen_at) <= self._window:
                new_sev = (
                    ev.severity
                    if _SEVERITY_ORDER[ev.severity] > _SEVERITY_ORDER[existing.severity]
                    else existing.severity
                )
                metrics = tuple(dict.fromkeys((*existing.metrics, ev.metric)))
                anomaly_ids = tuple(dict.fromkeys((*existing.anomaly_ids, ev.id)))
                ev_ids = (
                    tuple(dict.fromkeys((*existing.evidence_ids, ev.evidence_id)))
                    if ev.evidence_id is not None
                    else existing.evidence_ids
                )
                updated = existing.model_copy(
                    update={
                        "severity": new_sev,
                        "metrics": metrics,
                        "anomaly_ids": anomaly_ids,
                        "evidence_ids": ev_ids,
                        "last_seen_at": ts,
                        "occurrence_count": existing.occurrence_count + 1,
                    }
                )
            else:
                updated = CorrelatedIncident(
                    cluster=cluster,
                    title=default_title,
                    suggested_intent=intent,
                    severity=ev.severity,
                    metrics=(ev.metric,),
                    anomaly_ids=(ev.id,),
                    evidence_ids=(ev.evidence_id,) if ev.evidence_id is not None else (),
                    opened_at=ts,
                    last_seen_at=ts,
                    simulated=ev.simulated,
                )
            self._open_clusters[key] = updated
            touched[key] = updated

        result = tuple(touched.values())
        if self._db is not None:
            with self._db.session(write=True) as sess:
                for inc in result:
                    row = sess.get(IncidentRow, inc.incident_id)
                    if row is None:
                        summary_txt = f"Correlated anomalies: {', '.join(inc.metrics)}"
                        sess.add(
                            IncidentRow(
                                id=inc.incident_id,
                                title=inc.title[:256],
                                severity=inc.severity.value,
                                status="open",
                                root_cause_summary=summary_txt,
                                opened_at=inc.opened_at,
                                simulated=inc.simulated,
                            )
                        )
                    else:
                        row.severity = inc.severity.value
                        row.root_cause_summary = f"Correlated anomalies: {', '.join(inc.metrics)}"
                    for aid in inc.anomaly_ids:
                        arow = sess.get(AnomalyRow, aid)
                        if arow is not None:
                            arow.incident_id = inc.incident_id

        if self._bus is not None:
            corr_id = uuid4()
            for inc in result:
                if self.should_notify(inc):
                    await self._bus.publish(
                        BusEvent(
                            investigation_id=inc.incident_id,
                            correlation_id=corr_id,
                            event_type="monitoring.incident_correlated",
                            state=LifecycleState.ANOMALY_DETECTED,
                            evidence_ids=inc.evidence_ids,
                            summary=f"{inc.title} ({', '.join(inc.metrics)})",
                        )
                    )

        return result
