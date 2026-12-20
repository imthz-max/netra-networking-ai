"""Layer 3 Connectivity Agent: routing, gateway, ICMP, TCP, and HTTP fault analysis."""

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.tools.contracts import ToolResult


class ConnectivityAgent(SpecialistAgent):
    """Diagnoses unreachable hosts, gateway reachability, TCP, routing, and packet loss."""

    def __init__(self) -> None:
        super().__init__(AgentRole.CONNECTIVITY)

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        relevant = {"interfaces", "route", "ping", "traceroute", "tcp", "http_check"}
        missing = self.collect_missing(results, relevant)
        findings: list[SpecialistFinding] = []
        recommended: list[str] = []
        summary: dict[str, str | int | float | bool] = {}

        route_res = self.latest_ok(results, "route")
        if route_res and route_res.data:
            has_route = bool(route_res.data.get("default_route"))
            summary["default_route"] = has_route
            if not has_route:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="routing_no_default_gateway",
                        severity=Severity.WARNING,
                        statement="No IPv4 default gateway route is present.",
                        evidence_ids=(route_res.id,),
                    )
                )
            else:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="gateway_route_present",
                        severity=Severity.INFO,
                        statement="IPv4 default route is present.",
                        evidence_ids=(route_res.id,),
                    )
                )

        ping_res = self.latest_ok(results, "ping")
        if ping_res and ping_res.data:
            metrics = self.get_dict(ping_res.data, "metrics")
            if metrics:
                loss = self.get_float(metrics, "packet_loss_pct")
                rx = self.get_int(metrics, "received")
                tx = self.get_int(metrics, "transmitted")
                summary["packet_loss_pct"] = loss
                if rx == 0 and tx > 0:
                    findings.append(
                        SpecialistFinding(
                            specialist=self.role,
                            code="host_unreachable_icmp",
                            severity=Severity.CRITICAL,
                            statement=(
                                "Authorized host did not respond to ICMP echo requests (100% loss)."
                            ),
                            evidence_ids=(ping_res.id,),
                        )
                    )
                    recommended.append("traceroute")
                elif loss > 0.0:
                    findings.append(
                        SpecialistFinding(
                            specialist=self.role,
                            code="icmp_packet_loss",
                            severity=Severity.WARNING,
                            statement=f"ICMP packet loss observed at {loss:.1f}%.",
                            evidence_ids=(ping_res.id,),
                        )
                    )
                else:
                    findings.append(
                        SpecialistFinding(
                            specialist=self.role,
                            code="host_reachable_icmp",
                            severity=Severity.INFO,
                            statement=(
                                "Authorized host responded to ICMP probes with 0.0% packet loss."
                            ),
                            evidence_ids=(ping_res.id,),
                        )
                    )

        tcp_res = self.latest_ok(results, "tcp")
        if tcp_res and tcp_res.data:
            connected = bool(tcp_res.data.get("connected"))
            latency = self.get_float(tcp_res.data, "latency_ms")
            summary["tcp_connected"] = connected
            summary["tcp_latency_ms"] = round(latency, 2)
            if not connected:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="tcp_connection_refused",
                        severity=Severity.WARNING,
                        statement="The configured TCP service refused the connection.",
                        evidence_ids=(tcp_res.id,),
                    )
                )
            else:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="tcp_connected",
                        severity=Severity.INFO,
                        statement=f"TCP connection succeeded in {latency:.1f} ms.",
                        evidence_ids=(tcp_res.id,),
                    )
                )

        http_res = self.latest_ok(results, "http_check")
        if http_res and http_res.data:
            reachable = bool(http_res.data.get("reachable"))
            code = self.get_int(http_res.data, "status_code")
            summary["http_status_code"] = code
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="http_reachable" if reachable else "http_server_error",
                    severity=Severity.INFO if reachable else Severity.WARNING,
                    statement=f"Authorized HTTP endpoint responded with status {code}.",
                    evidence_ids=(http_res.id,),
                )
            )

        trace_res = self.latest_ok(results, "traceroute")
        if trace_res and trace_res.data:
            hops = self.get_list(trace_res.data, "hops")
            timeouts = sum(1 for h in hops if isinstance(h, dict) and h.get("address") is None)
            summary["traceroute_hops"] = len(hops)
            if timeouts > 0:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="traceroute_timeout_hops",
                        severity=Severity.WARNING if timeouts == len(hops) else Severity.INFO,
                        statement=f"Traceroute hit {timeouts} unresponsive hop(s) of {len(hops)}.",
                        evidence_ids=(trace_res.id,),
                    )
                )

        if (
            not tcp_res or any(r.tool == "tcp" and r.status == "timeout" for r in results)
        ) and not ping_res:
            recommended.append("ping")

        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            missing_evidence=tuple(missing),
            recommended_tools=tuple(dict.fromkeys(recommended)),
            metrics_summary=summary,
        )
