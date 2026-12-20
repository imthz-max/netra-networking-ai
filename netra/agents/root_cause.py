"""Layer 3 Root-Cause Analysis Agent: multi-specialist synthesis and competing hypotheses."""

from dataclasses import dataclass
from typing import Final
from uuid import UUID

from pydantic import Field

from netra.agents.base import AgentContext, BaseAgent
from netra.agents.specialist_base import SpecialistFinding, SpecialistReport
from netra.config import Contract
from netra.schemas.agents import (
    AgentMessage,
    AgentRole,
    HypothesisRecord,
    MessageType,
)
from netra.schemas.common import Severity
from netra.tools.contracts import ToolResult


@dataclass(frozen=True, slots=True)
class _HypothesisTemplate:
    cluster: str
    weight: float
    explanation: str
    alternative: str
    action: str
    follow_up_tools: tuple[str, ...] = ()


_FAULT_TEMPLATES: Final[dict[str, _HypothesisTemplate]] = {
    "no_active_interfaces": _HypothesisTemplate(
        cluster="link_down",
        weight=0.90,
        explanation="No active non-loopback network interface is currently up",
        alternative="Virtual or physical adapter is administratively disabled on the host",
        action="Inspect host Wi-Fi or Ethernet link state, cable connection, and interface status",
        follow_up_tools=("arp",),
    ),
    "no_default_route": _HypothesisTemplate(
        cluster="missing_gateway",
        weight=0.72,
        explanation="Host has no usable IPv4 default gateway route configured",
        alternative="DHCP lease renewal stalled or upstream router stopped advertising a gateway",
        action="Verify local gateway reachability, DHCP lease state, or static default route",
        follow_up_tools=("arp", "ping"),
    ),
    "routing_no_default_gateway": _HypothesisTemplate(
        cluster="missing_gateway",
        weight=0.72,
        explanation="Host has no usable IPv4 default gateway route configured",
        alternative="DHCP lease renewal stalled or upstream router stopped advertising a gateway",
        action="Verify local gateway reachability, DHCP lease state, or static default route",
        follow_up_tools=("arp", "ping"),
    ),
    "host_unreachable_icmp": _HypothesisTemplate(
        cluster="icmp_unreachable",
        weight=0.82,
        explanation="Authorized host did not reply to ICMP echo requests",
        alternative="Intermediate firewall filters ICMP echo or remote host is offline",
        action="Inspect firewall filtering and run traceroute or TCP check to locate the drop",
        follow_up_tools=("traceroute", "tcp"),
    ),
    "icmp_packet_loss": _HypothesisTemplate(
        cluster="path_packet_loss",
        weight=0.68,
        explanation="Packet loss observed along the authorized ICMP probe path",
        alternative="Control-plane ICMP rate limiting at target or congested intermediate link",
        action="Verify path hops with traceroute and compare TCP latency for transport impact",
        follow_up_tools=("traceroute",),
    ),
    "performance_packet_loss": _HypothesisTemplate(
        cluster="path_packet_loss",
        weight=0.74,
        explanation="Packet loss observed along the authorized ICMP probe path",
        alternative="Control-plane ICMP rate limiting at target or congested intermediate link",
        action="Verify path hops with traceroute and compare interface drop counters",
        follow_up_tools=("traceroute", "interfaces"),
    ),
    "tcp_connection_refused": _HypothesisTemplate(
        cluster="tcp_service_fault",
        weight=0.78,
        explanation="Configured authorized TCP endpoint refused connection attempts",
        alternative="Target application daemon is stopped or host firewall rejects the port",
        action="Verify target service process status, listening port binding, and firewall policy",
        follow_up_tools=("ping", "http_check"),
    ),
    "http_server_error": _HypothesisTemplate(
        cluster="http_application_fault",
        weight=0.70,
        explanation="Authorized HTTP endpoint returned an unsuccessful or failing response",
        alternative="Backend application overload or reverse proxy misconfiguration",
        action="Check authorized application logs and backend upstream dependencies",
    ),
    "traceroute_timeout_hops": _HypothesisTemplate(
        cluster="path_filtering_or_loop",
        weight=0.52,
        explanation="Intermediate hops timed out along the authorized traceroute path",
        alternative=(
            "Transit routers deprioritize ICMP TTL-exceeded replies without data-plane loss"
        ),
        action=(
            "Compare end-to-end ping loss and TCP latency before attributing intermediate faults"
        ),
        follow_up_tools=("ping",),
    ),
    "dns_isolated_failure": _HypothesisTemplate(
        cluster="dns_resolution_fault",
        weight=0.84,
        explanation="DNS resolution failed while IP routing or TCP connectivity remains functional",
        alternative="Upstream configured DNS resolver is unreachable or hostname does not exist",
        action="Compare local resolver behavior against authorized secondary resolvers",
        follow_up_tools=("dns_compare",),
    ),
    "dns_no_answer": _HypothesisTemplate(
        cluster="dns_resolution_fault",
        weight=0.68,
        explanation="System DNS resolver returned no address for the configured hostname",
        alternative="Resolver timeout, NXDOMAIN record, or broader network path failure",
        action="Test authorized secondary resolvers and verify local DNS client settings",
        follow_up_tools=("dns_compare", "ping"),
    ),
    "dns_slow_lookup": _HypothesisTemplate(
        cluster="dns_latency",
        weight=0.60,
        explanation="DNS name resolution added substantial lookup latency",
        alternative="Primary resolver failover delay or congested UDP path to DNS server",
        action="Run multi-resolver comparison to isolate primary resolver slowness",
        follow_up_tools=("dns_compare",),
    ),
    "bottleneck_dns_latency": _HypothesisTemplate(
        cluster="dns_latency",
        weight=0.64,
        explanation="DNS name resolution is a measurable contributor to connection delay",
        alternative="Cold cache miss at recursive resolver or elevated RTT to DNS server",
        action="Compare multiple authorized resolvers and monitor DNS timing stability",
        follow_up_tools=("dns_compare",),
    ),
    "dns_inconsistent_resolvers": _HypothesisTemplate(
        cluster="dns_divergence",
        weight=0.76,
        explanation="Authorized DNS resolvers returned inconsistent or partial answers",
        alternative="Expected CDN geo-steering, split-horizon DNS, or stale resolver caching",
        action="Review authoritative DNS zone configuration and resolver cache consistency",
    ),
    "dns_response_divergence": _HypothesisTemplate(
        cluster="dns_divergence",
        weight=0.76,
        explanation="Authorized DNS resolvers returned inconsistent or partial answers",
        alternative="Expected CDN geo-steering, split-horizon DNS, or unauthorized DNS tampering",
        action="Compare TTLs and record answers directly with authoritative nameservers",
    ),
    "high_tcp_latency": _HypothesisTemplate(
        cluster="transport_latency",
        weight=0.66,
        explanation="TCP handshake RTT indicates elevated end-to-end transport delay",
        alternative="Remote service accept-queue backlog or WAN congestion along the path",
        action="Compare ICMP RTT, jitter, and traceroute hop timings to localize latency",
        follow_up_tools=("ping", "traceroute"),
    ),
    "high_icmp_latency": _HypothesisTemplate(
        cluster="transport_latency",
        weight=0.62,
        explanation="ICMP probe RTT is elevated relative to healthy local baseline bounds",
        alternative="Remote transit path congestion or transient Wi-Fi link contention",
        action="Inspect path hop timings and host interface utilization counters",
        follow_up_tools=("traceroute", "interfaces"),
    ),
    "high_jitter": _HypothesisTemplate(
        cluster="path_jitter",
        weight=0.58,
        explanation="High ICMP RTT variance indicates queueing delay or wireless contention",
        alternative="Bursty local background transfers causing temporary interface queueing",
        action="Check Wi-Fi signal quality, interface queue drops, and competing traffic spikes",
        follow_up_tools=("interfaces", "sockets"),
    ),
    "throughput_measured": _HypothesisTemplate(
        cluster="low_throughput",
        weight=0.56,
        explanation="Measured throughput is below expected capacity threshold",
        alternative="Shared link contention or negotiated low-speed Wi-Fi/Ethernet PHY rate",
        action="Inspect interface link speed, error counters, and active concurrent flows",
        follow_up_tools=("interfaces",),
    ),
    "interface_packet_drops": _HypothesisTemplate(
        cluster="interface_drops",
        weight=0.66,
        explanation="Host network interfaces recorded packet drops or frame errors",
        alternative="Transient burst overflow during interface ring-buffer saturation",
        action="Check interface duplex/driver stats, cable integrity, and socket burst volume",
        follow_up_tools=("sockets",),
    ),
    "interface_errors_or_drops": _HypothesisTemplate(
        cluster="interface_drops",
        weight=0.66,
        explanation="Host network interfaces recorded packet drops or frame errors",
        alternative="Hardware link noise or transient NIC buffer exhaustion under burst traffic",
        action="Check interface hardware counters and correlate with concurrent socket activity",
        follow_up_tools=("sockets",),
    ),
    "traffic_volume_spike": _HypothesisTemplate(
        cluster="traffic_congestion",
        weight=0.58,
        explanation="Aggregate interface byte rate exceeded the established rolling baseline",
        alternative="Authorized large software update, backup sync, or media transfer",
        action="Review active socket counts and interface drop counters on the host",
        follow_up_tools=("sockets",),
    ),
    "traffic_incident_correlation": _HypothesisTemplate(
        cluster="traffic_congestion",
        weight=0.78,
        explanation="Traffic volume surge coincides with elevated network latency or loss",
        alternative="External upstream congestion occurring independently of local throughput",
        action="Correlate host socket activity with interface queue drops and RTT probes",
        follow_up_tools=("sockets", "ping"),
    ),
    "unexpected_device_observed": _HypothesisTemplate(
        cluster="unexpected_neighbor",
        weight=0.62,
        explanation="Observed ARP or discovery neighbor absent from known authorized inventory",
        alternative="Legitimate guest device, DHCP lease churn, or newly deployed endpoint",
        action="Confirm device ownership and MAC mapping against DHCP/router lease tables",
        follow_up_tools=("arp",),
    ),
    "service_inventory_change": _HypothesisTemplate(
        cluster="listening_port_drift",
        weight=0.58,
        explanation="Listening host socket count exceeds expected service baseline",
        alternative="Recently started authorized local service or ephemeral diagnostic listener",
        action="Audit active listening sockets on the host against expected services",
    ),
    "unusual_connection_volume": _HypothesisTemplate(
        cluster="connection_volume",
        weight=0.56,
        explanation="High count of established connections exceeds normal host baseline",
        alternative="High-concurrency browser session, CI build, or connection-pooled workload",
        action="Inspect application workload and correlate with interface throughput",
        follow_up_tools=("interfaces",),
    ),
    "device_disappeared": _HypothesisTemplate(
        cluster="device_absent",
        weight=0.46,
        explanation="Previously observed network device was not seen in current neighbor checks",
        alternative="Device entered sleep/power-saving mode or ARP cache entry expired naturally",
        action="Re-check ARP/authorized discovery or ping target if authorized",
        follow_up_tools=("arp",),
    ),
}


class RootCauseAnalysis(Contract):
    """Synthesized hypotheses, evidence separation, and missing diagnostics."""

    hypotheses: tuple[HypothesisRecord, ...] = ()
    observed_symptoms: tuple[str, ...] = ()
    confirmed_facts: tuple[str, ...] = ()
    alternative_explanations: tuple[str, ...] = ()
    supporting_evidence_ids: tuple[UUID, ...] = ()
    contradicting_evidence_ids: tuple[UUID, ...] = ()
    missing_information: tuple[str, ...] = ()
    requested_tools: tuple[str, ...] = ()
    recommended_actions: tuple[str, ...] = ()
    topology_summary: dict[str, int] = Field(default_factory=dict)


class RootCauseAgent(BaseAgent):
    """Combines multi-specialist reports into ranked competing hypotheses."""

    def __init__(self) -> None:
        super().__init__(AgentRole.ROOT_CAUSE)

    def synthesize(
        self,
        *,
        reports: tuple[SpecialistReport, ...],
        results: tuple[ToolResult, ...],
    ) -> RootCauseAnalysis:
        confirmed_facts: list[str] = []
        observed_symptoms: list[str] = []
        alternative_explanations: list[str] = []
        missing_info: list[str] = []
        requested_tools: list[str] = []
        topology_summary: dict[str, int] = {}

        ok_by_tool: dict[str, list[ToolResult]] = {}
        failed_tools: list[str] = []
        for res in results:
            if res.status == "ok":
                ok_by_tool.setdefault(res.tool, []).append(res)
            else:
                failed_tools.append(f"{res.tool}: {res.status}")

        for note in failed_tools:
            if note not in missing_info:
                missing_info.append(note)

        fault_findings: list[SpecialistFinding] = []
        for report in reports:
            for item in report.missing_evidence:
                if item not in missing_info:
                    missing_info.append(item)
            for tool in report.recommended_tools:
                if tool not in requested_tools:
                    requested_tools.append(tool)
            if report.topology is not None:
                topology_summary = {
                    "devices": len(report.topology.devices),
                    "links": len(report.topology.links),
                    "subnets": len(report.topology.subnets),
                    "appeared_ips": len(report.topology.appeared_ips),
                    "disappeared_ips": len(report.topology.disappeared_ips),
                }

            for finding in report.findings:
                if not finding.observed:
                    # Curated knowledge & historical guidance never become live confirmed facts.
                    if finding.statement not in alternative_explanations:
                        alternative_explanations.append(finding.statement)
                    continue

                if finding.statement not in confirmed_facts:
                    confirmed_facts.append(finding.statement)
                if finding.severity in {Severity.WARNING, Severity.CRITICAL}:
                    if finding.statement not in observed_symptoms:
                        observed_symptoms.append(finding.statement)
                    fault_findings.append(finding)

        contradicting_by_cluster, global_contradictions = _find_contradictions(ok_by_tool)

        grouped: dict[str, list[tuple[SpecialistFinding, _HypothesisTemplate]]] = {}
        for finding in fault_findings:
            template = _FAULT_TEMPLATES.get(finding.code)
            if template is None:
                continue
            grouped.setdefault(template.cluster, []).append((finding, template))

        hypotheses: list[HypothesisRecord] = []
        all_supporting: list[UUID] = []
        for cluster, items in grouped.items():
            primary_template = items[0][1]
            supp_ids: list[UUID] = []
            for finding, template in items:
                if template.weight > primary_template.weight:
                    primary_template = template
                for ev_id in finding.evidence_ids:
                    if ev_id not in supp_ids:
                        supp_ids.append(ev_id)
                    if ev_id not in all_supporting:
                        all_supporting.append(ev_id)
                for follow in template.follow_up_tools:
                    if follow not in ok_by_tool and follow not in requested_tools:
                        requested_tools.append(follow)

            cluster_contradictions = tuple(contradicting_by_cluster.get(cluster, ()))
            corroboration_bonus = 0.04 * max(0, len(items) - 1)
            conflict_penalty = 0.25 if cluster_contradictions else 0.0
            score = max(
                0.05, min(0.95, primary_template.weight + corroboration_bonus - conflict_penalty)
            )
            hypotheses.append(
                HypothesisRecord(
                    explanation=primary_template.explanation,
                    alternative=primary_template.alternative,
                    supporting_ids=tuple(supp_ids),
                    contradicting_ids=cluster_contradictions,
                    confidence=round(score, 2),
                    confidence_type="heuristic",
                    action=primary_template.action,
                )
            )
            if primary_template.alternative not in alternative_explanations:
                alternative_explanations.append(primary_template.alternative)

        hypotheses.extend(_synthesize_competing_hypotheses(grouped, ok_by_tool))

        hypotheses.sort(key=lambda h: (h.confidence, len(h.supporting_ids)), reverse=True)

        actions: list[str] = []
        for hyp in hypotheses:
            if hyp.action not in actions:
                actions.append(hyp.action)

        return RootCauseAnalysis(
            hypotheses=tuple(hypotheses),
            observed_symptoms=tuple(observed_symptoms),
            confirmed_facts=tuple(confirmed_facts),
            alternative_explanations=tuple(alternative_explanations),
            supporting_evidence_ids=tuple(all_supporting),
            contradicting_evidence_ids=tuple(global_contradictions),
            missing_information=tuple(missing_info),
            requested_tools=tuple(requested_tools),
            recommended_actions=tuple(actions),
            topology_summary=topology_summary,
        )

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]:
        reply = self.build_message(
            investigation_id=context.investigation_id,
            correlation_id=context.correlation_id,
            recipient=AgentRole.VERIFIER,
            message_type=MessageType.TASK_RESULT,
            task_id=message.task_id,
            evidence_ids=tuple(r.id for r in context.evidence if r.status == "ok"),
            status="ok",
        )
        return (reply,)


def _find_contradictions(
    ok_by_tool: dict[str, list[ToolResult]],
) -> tuple[dict[str, list[UUID]], list[UUID]]:
    """Identify cross-measurement contradictions across repeat runs or opposing layers."""
    by_cluster: dict[str, list[UUID]] = {}
    global_ids: list[UUID] = []

    def add_conflict(cluster: str, ids: list[UUID]) -> None:
        bucket = by_cluster.setdefault(cluster, [])
        for ev_id in ids:
            if ev_id not in bucket:
                bucket.append(ev_id)
            if ev_id not in global_ids:
                global_ids.append(ev_id)

    dns_runs = ok_by_tool.get("dns", [])
    if len({bool(r.data and r.data.get("resolved")) for r in dns_runs}) > 1:
        add_conflict("dns_resolution_fault", [r.id for r in dns_runs])

    tcp_runs = ok_by_tool.get("tcp", [])
    if len({bool(r.data and r.data.get("connected")) for r in tcp_runs}) > 1:
        add_conflict("tcp_service_fault", [r.id for r in tcp_runs])

    route_runs = ok_by_tool.get("route", [])
    if len({bool(r.data and r.data.get("default_route")) for r in route_runs}) > 1:
        add_conflict("missing_gateway", [r.id for r in route_runs])

    ping_runs = ok_by_tool.get("ping", [])
    ping_states = {_ping_reachable(r) for r in ping_runs if _ping_reachable(r) is not None}
    if len(ping_states) > 1:
        add_conflict("icmp_unreachable", [r.id for r in ping_runs])

    cmp_runs = ok_by_tool.get("dns_compare", [])
    if dns_runs and cmp_runs:
        any_dns_failed = any(r.data and r.data.get("resolved") is False for r in dns_runs)
        any_cmp_consistent_ok = any(
            r.data and r.data.get("consistent") is True and _cmp_has_addresses(r) for r in cmp_runs
        )
        if any_dns_failed and any_cmp_consistent_ok:
            add_conflict("dns_resolution_fault", [r.id for r in (*dns_runs, *cmp_runs)])

    if ping_runs and (tcp_runs or ok_by_tool.get("http_check")):
        icmp_down = [r for r in ping_runs if _ping_reachable(r) is False]
        tcp_up = [r for r in tcp_runs if r.data and r.data.get("connected") is True]
        http_up = [
            r
            for r in ok_by_tool.get("http_check", [])
            if r.data and r.data.get("reachable") is True
        ]
        if icmp_down and (tcp_up or http_up):
            add_conflict("icmp_unreachable", [r.id for r in (*icmp_down, *tcp_up, *http_up)])

    return by_cluster, global_ids


def _synthesize_competing_hypotheses(
    grouped: dict[str, list[tuple[SpecialistFinding, _HypothesisTemplate]]],
    ok_by_tool: dict[str, list[ToolResult]],
) -> list[HypothesisRecord]:
    """Emit explicit competing hypotheses when multiple fault mechanisms fit observed clues."""
    competing: list[HypothesisRecord] = []

    if "icmp_unreachable" in grouped:
        tcp_up = [
            r for r in ok_by_tool.get("tcp", []) if r.data and r.data.get("connected") is True
        ]
        ping_ids = tuple(
            ev_id for finding, _ in grouped["icmp_unreachable"] for ev_id in finding.evidence_ids
        )
        if tcp_up:
            competing.append(
                HypothesisRecord(
                    explanation=(
                        "Target or path filters ICMP echo while TCP services remain reachable"
                    ),
                    alternative="Asymmetric ICMP routing drop without affecting TCP port traffic",
                    supporting_ids=tuple(r.id for r in tcp_up),
                    contradicting_ids=ping_ids,
                    confidence=0.72,
                    confidence_type="heuristic",
                    action="Prefer TCP/HTTP reachability checks over ICMP echo for this target",
                )
            )

    if "dns_resolution_fault" in grouped:
        supp = tuple(
            ev_id
            for finding, _ in grouped["dns_resolution_fault"]
            for ev_id in finding.evidence_ids
        )
        competing.append(
            HypothesisRecord(
                explanation=(
                    "Requested hostname may be nonexistent or restricted to internal split-DNS"
                ),
                alternative="Local system resolver configuration or upstream DNS forwarder outage",
                supporting_ids=supp,
                contradicting_ids=(),
                confidence=0.45,
                confidence_type="heuristic",
                action="Test a second known authorized hostname against secondary resolvers",
            )
        )

    return competing


def _ping_reachable(result: ToolResult) -> bool | None:
    if result.data is None:
        return None
    metrics = result.data.get("metrics")
    if not isinstance(metrics, dict):
        return None
    tx = metrics.get("transmitted")
    rx = metrics.get("received")
    if not isinstance(tx, int) or not isinstance(rx, int) or tx <= 0:
        return None
    return rx > 0


def _cmp_has_addresses(result: ToolResult) -> bool:
    if result.data is None:
        return False
    answers = result.data.get("answers")
    if not isinstance(answers, list):
        return False
    return any(
        isinstance(row, dict) and isinstance(row.get("addresses"), list) and bool(row["addresses"])
        for row in answers
    )
