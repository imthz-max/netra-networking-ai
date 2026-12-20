"""Layer 3 DNS Agent: resolution checks, multi-resolver consistency, and fault isolation."""

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.tools.contracts import ToolResult


class DnsAgent(SpecialistAgent):
    """Analyzes DNS failures, timing, resolver inconsistencies, and connectivity isolation."""

    def __init__(self) -> None:
        super().__init__(AgentRole.DNS)

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        relevant = {"dns", "dns_compare"}
        missing = self.collect_missing(results, relevant)
        findings: list[SpecialistFinding] = []
        recommended: list[str] = []
        summary: dict[str, str | int | float | bool] = {}

        route_res = self.latest_ok(results, "route")
        tcp_res = self.latest_ok(results, "tcp")
        ping_res = self.latest_ok(results, "ping")
        ping_metrics = self.get_dict(ping_res.data, "metrics") if ping_res and ping_res.data else {}
        general_connectivity_ok = bool(
            (route_res and route_res.data and route_res.data.get("default_route"))
            or (tcp_res and tcp_res.data and tcp_res.data.get("connected"))
            or (ping_metrics and self.get_int(ping_metrics, "received") > 0)
        )

        dns_res = self.latest_ok(results, "dns")
        if dns_res and dns_res.data:
            resolved = bool(dns_res.data.get("resolved"))
            dns_ms = self.get_float(dns_res.data, "dns_ms")
            summary["resolved"] = resolved
            summary["dns_ms"] = round(dns_ms, 2)
            if not resolved:
                code = "dns_isolated_failure" if general_connectivity_ok else "dns_no_answer"
                stmt = (
                    "DNS lookup returned no address while IP connectivity checks succeeded."
                    if general_connectivity_ok
                    else "System resolver returned no address for the configured name."
                )
                supporting_conn = tcp_res or ping_res or route_res
                ev_ids = (
                    (dns_res.id, supporting_conn.id)
                    if general_connectivity_ok and supporting_conn is not None
                    else (dns_res.id,)
                )
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code=code,
                        severity=Severity.WARNING,
                        statement=stmt,
                        evidence_ids=ev_ids,
                    )
                )
                recommended.append("dns_compare")
            else:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="dns_resolved",
                        severity=Severity.INFO,
                        statement=f"Configured hostname resolved in {dns_ms:.1f} ms.",
                        evidence_ids=(dns_res.id,),
                    )
                )
                if dns_ms >= 500.0:
                    findings.append(
                        SpecialistFinding(
                            specialist=self.role,
                            code="dns_slow_lookup",
                            severity=Severity.WARNING,
                            statement=f"DNS resolution latency ({dns_ms:.1f} ms) reached 500 ms.",
                            evidence_ids=(dns_res.id,),
                        )
                    )
                    recommended.append("dns_compare")

        cmp_res = self.latest_ok(results, "dns_compare")
        if cmp_res and cmp_res.data:
            consistent = bool(cmp_res.data.get("consistent"))
            answers = self.get_list(cmp_res.data, "answers")
            resolver_count = len(answers)
            summary["resolvers_checked"] = resolver_count
            summary["resolvers_consistent"] = consistent
            if not consistent:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="dns_inconsistent_resolvers",
                        severity=Severity.WARNING,
                        statement=(
                            "Authorized DNS resolvers returned inconsistent or incomplete answers."
                        ),
                        evidence_ids=(cmp_res.id,),
                    )
                )
            else:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="dns_resolvers_consistent",
                        severity=Severity.INFO,
                        statement=(
                            f"All {resolver_count} authorized resolvers returned consistent IPs."
                        ),
                        evidence_ids=(cmp_res.id,),
                    )
                )

        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            missing_evidence=tuple(missing),
            recommended_tools=tuple(dict.fromkeys(recommended)),
            metrics_summary=summary,
        )
