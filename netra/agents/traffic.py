"""Layer 3 Traffic Analysis Agent: interface statistics, sockets, spikes, and correlation."""

from datetime import UTC
from math import isfinite

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.schemas.network import BaselineSnapshot
from netra.tools.contracts import ToolResult


def compute_throughput_bps(previous: ToolResult, current: ToolResult) -> float | None:
    """Compute aggregate bits/s between two matching ok interface ToolResults."""
    if (
        previous.tool != "interfaces"
        or current.tool != "interfaces"
        or previous.status != "ok"
        or current.status != "ok"
        or previous.simulated != current.simulated
        or previous.data is None
        or current.data is None
    ):
        return None
    elapsed = (
        current.timestamp.astimezone(UTC) - previous.timestamp.astimezone(UTC)
    ).total_seconds()
    if elapsed <= 0:
        return None
    if previous.data.get("interfaces_up") != current.data.get("interfaces_up") or previous.data.get(
        "interfaces_total"
    ) != current.data.get("interfaces_total"):
        return None
    before_sent = SpecialistAgent.get_int(previous.data, "bytes_sent")
    before_recv = SpecialistAgent.get_int(previous.data, "bytes_received")
    after_sent = SpecialistAgent.get_int(current.data, "bytes_sent")
    after_recv = SpecialistAgent.get_int(current.data, "bytes_received")
    delta_sent = after_sent - before_sent
    delta_recv = after_recv - before_recv
    if delta_sent < 0 or delta_recv < 0:
        return None
    try:
        bps = 8.0 * (delta_sent + delta_recv) / elapsed
    except OverflowError:
        return None
    return bps if isfinite(bps) else None


class TrafficAgent(SpecialistAgent):
    """Analyzes interface counters, socket metadata, traffic spikes, and incident correlation."""

    def __init__(
        self,
        *,
        previous_interfaces: ToolResult | None = None,
        traffic_baseline: BaselineSnapshot | None = None,
        active_incident_codes: tuple[str, ...] = (),
    ) -> None:
        super().__init__(AgentRole.TRAFFIC)
        self._previous = previous_interfaces
        self._baseline = traffic_baseline
        self._active_incidents = active_incident_codes

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        relevant = {"interfaces", "sockets", "scapy_capture"}
        missing = self.collect_missing(results, relevant)
        findings: list[SpecialistFinding] = []
        summary: dict[str, str | int | float | bool] = {}

        iface_res = self.latest_ok(results, "interfaces")
        spike_detected = False
        if iface_res and iface_res.data:
            sent = self.get_int(iface_res.data, "bytes_sent")
            recv = self.get_int(iface_res.data, "bytes_received")
            errors = self.get_int(iface_res.data, "errors_in") + self.get_int(
                iface_res.data, "errors_out"
            )
            drops = self.get_int(iface_res.data, "drops_in") + self.get_int(
                iface_res.data, "drops_out"
            )
            summary["bytes_sent"] = sent
            summary["bytes_received"] = recv
            summary["interface_errors"] = errors
            summary["interface_drops"] = drops
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="interface_traffic_totals",
                    severity=Severity.INFO,
                    statement=f"Aggregate interface counters: {recv} B received, {sent} B sent.",
                    evidence_ids=(iface_res.id,),
                )
            )
            if errors > 0 or drops > 0:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="interface_errors_or_drops",
                        severity=Severity.WARNING,
                        statement=f"Interface reported {errors} error(s) and {drops} drop(s).",
                        evidence_ids=(iface_res.id,),
                    )
                )
            if self._previous is not None:
                bps = compute_throughput_bps(self._previous, iface_res)
                if bps is not None:
                    summary["throughput_bps"] = round(bps, 2)
                    if (
                        self._baseline is not None
                        and self._baseline.sample_count >= 5
                        and self._baseline.median_value is not None
                    ):
                        center = self._baseline.median_value
                        mad = self._baseline.mad_value or 0.0
                        if (bps - center) > max(6 * mad, center / 2, 64_000):
                            spike_detected = True
                            findings.append(
                                SpecialistFinding(
                                    specialist=self.role,
                                    code="traffic_volume_spike",
                                    severity=Severity.WARNING,
                                    statement=(
                                        f"Aggregate traffic rate ({bps / 1000:.1f} kbps) "
                                        "exceeded the rolling baseline."
                                    ),
                                    evidence_ids=(iface_res.id,),
                                )
                            )

        sock_res = self.latest_ok(results, "sockets")
        if sock_res and sock_res.data:
            total = self.get_int(sock_res.data, "total_sockets")
            established = self.get_int(sock_res.data, "established")
            listening = self.get_int(sock_res.data, "listening")
            summary["total_sockets"] = total
            summary["established_sockets"] = established
            summary["listening_sockets"] = listening
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="socket_metadata_summary",
                    severity=Severity.WARNING if established >= 100 else Severity.INFO,
                    statement=(
                        f"Host socket summary: {total} total ({established} established, "
                        f"{listening} listening)."
                    ),
                    evidence_ids=(sock_res.id,),
                )
            )

        if spike_detected and iface_res is not None:
            latency_issue = any(
                r.status == "ok"
                and r.data is not None
                and (
                    (r.tool == "tcp" and self.get_float(r.data, "latency_ms") >= 250.0)
                    or (
                        r.tool == "ping"
                        and self.get_float(self.get_dict(r.data, "metrics"), "packet_loss_pct")
                        > 0.0
                    )
                )
                for r in results
            )
            if latency_issue or self._active_incidents:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="traffic_incident_correlation",
                        severity=Severity.WARNING,
                        statement=(
                            "Traffic spike coincides with elevated latency, packet loss, or "
                            "active incident alerts."
                        ),
                        evidence_ids=(iface_res.id,),
                    )
                )

        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            missing_evidence=tuple(missing),
            metrics_summary=summary,
        )
