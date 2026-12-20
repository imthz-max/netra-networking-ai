"""Layer 3 Performance Agent: latency, jitter, packet loss, throughput, and bottlenecks."""

from collections.abc import Mapping

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.schemas.network import BaselineSnapshot
from netra.tools.contracts import ToolResult


class PerformanceAgent(SpecialistAgent):
    """Analyzes latency, jitter, loss, throughput, baseline deviations, and bottlenecks."""

    def __init__(self, *, baselines: Mapping[str, BaselineSnapshot] | None = None) -> None:
        super().__init__(AgentRole.PERFORMANCE)
        self._baselines = dict(baselines or {})

    def _baseline_deviation(self, metric: str, value: float) -> bool:
        snap = self._baselines.get(metric)
        if snap is None or snap.sample_count < 5 or snap.median_value is None:
            return False
        mad = snap.mad_value or 0.0
        floor = 50.0 if metric.endswith("_ms") else 64_000.0
        return (value - snap.median_value) > max(6 * mad, snap.median_value * 0.5, floor)

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        relevant = {"ping", "tcp", "dns", "interfaces", "iperf3_test"}
        missing = self.collect_missing(results, relevant)
        findings: list[SpecialistFinding] = []
        recommended: list[str] = []
        summary: dict[str, str | int | float | bool] = {}

        dns_ms: float | None = None
        tcp_ms: float | None = None
        ping_avg: float | None = None

        dns_res = self.latest_ok(results, "dns")
        if dns_res and dns_res.data and dns_res.data.get("resolved"):
            dns_ms = self.get_float(dns_res.data, "dns_ms")
            summary["dns_ms"] = round(dns_ms, 2)
            if dns_ms >= 500.0 or self._baseline_deviation("dns_ms", dns_ms):
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="bottleneck_dns_latency",
                        severity=Severity.WARNING,
                        statement=(
                            f"Elevated DNS resolution time ({dns_ms:.1f} ms) adds lookup delay."
                        ),
                        evidence_ids=(dns_res.id,),
                    )
                )

        tcp_res = self.latest_ok(results, "tcp")
        if tcp_res and tcp_res.data and tcp_res.data.get("connected"):
            tcp_ms = self.get_float(tcp_res.data, "latency_ms")
            summary["tcp_latency_ms"] = round(tcp_ms, 2)
            if tcp_ms >= 250.0 or self._baseline_deviation("latency_ms", tcp_ms):
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="high_tcp_latency",
                        severity=Severity.WARNING,
                        statement=f"TCP handshake latency ({tcp_ms:.1f} ms) exceeded threshold.",
                        evidence_ids=(tcp_res.id,),
                    )
                )

        ping_res = self.latest_ok(results, "ping")
        if ping_res and ping_res.data:
            metrics = self.get_dict(ping_res.data, "metrics")
            if metrics:
                loss = self.get_float(metrics, "packet_loss_pct")
                avg = metrics.get("avg_ms")
                jitter = metrics.get("jitter_ms")
                summary["packet_loss_pct"] = loss
                if isinstance(avg, int | float):
                    ping_avg = float(avg)
                    summary["ping_avg_ms"] = round(ping_avg, 2)
                    if ping_avg >= 150.0 or self._baseline_deviation("ping_ms", ping_avg):
                        findings.append(
                            SpecialistFinding(
                                specialist=self.role,
                                code="high_icmp_latency",
                                severity=Severity.WARNING,
                                statement=(f"Average ICMP RTT is elevated at {ping_avg:.1f} ms."),
                                evidence_ids=(ping_res.id,),
                            )
                        )
                if isinstance(jitter, int | float):
                    jitter_val = float(jitter)
                    summary["jitter_ms"] = round(jitter_val, 2)
                    if jitter_val >= 30.0:
                        findings.append(
                            SpecialistFinding(
                                specialist=self.role,
                                code="high_jitter",
                                severity=Severity.WARNING,
                                statement=(
                                    f"Elevated RTT jitter observed ({jitter_val:.1f} ms stddev)."
                                ),
                                evidence_ids=(ping_res.id,),
                            )
                        )
                if loss > 0.0:
                    findings.append(
                        SpecialistFinding(
                            specialist=self.role,
                            code="performance_packet_loss",
                            severity=Severity.CRITICAL if loss >= 25.0 else Severity.WARNING,
                            statement=f"Packet loss of {loss:.1f}% degrades effective throughput.",
                            evidence_ids=(ping_res.id,),
                        )
                    )

        iperf_res = self.latest_ok(results, "iperf3_test")
        if iperf_res and iperf_res.data:
            iperf_sum = self.get_dict(iperf_res.data, "summary")
            if iperf_sum:
                bps = self.get_float(iperf_sum, "bits_per_second")
                summary["throughput_bps"] = round(bps, 1)
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="throughput_measured",
                        severity=Severity.WARNING if bps < 5_000_000 else Severity.INFO,
                        statement=f"Throughput check measured {bps / 1_000_000:.2f} Mbps.",
                        evidence_ids=(iperf_res.id,),
                    )
                )

        iface_res = self.latest_ok(results, "interfaces")
        if iface_res and iface_res.data:
            drops = self.get_int(iface_res.data, "drops_in") + self.get_int(
                iface_res.data, "drops_out"
            )
            summary["interface_drops"] = drops
            if drops > 0:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="interface_packet_drops",
                        severity=Severity.WARNING,
                        statement=f"Non-loopback interfaces recorded {drops} dropped packets.",
                        evidence_ids=(iface_res.id,),
                    )
                )

        if ping_avg is None and not ping_res:
            recommended.append("ping")

        if dns_ms is not None and tcp_ms is not None and dns_ms > tcp_ms * 3 and dns_ms >= 250.0:
            summary["suspected_bottleneck"] = "dns"
        elif tcp_ms is not None and tcp_ms >= 250.0:
            summary["suspected_bottleneck"] = "transport_path"

        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            missing_evidence=tuple(missing),
            recommended_tools=tuple(dict.fromkeys(recommended)),
            metrics_summary=summary,
        )
