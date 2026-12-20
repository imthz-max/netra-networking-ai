"""Layer 3 Network Knowledge Agent: protocol context and curated troubleshooting procedures."""

from typing import Final

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.config import Contract
from netra.llm.contracts import Intent
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.tools.contracts import ToolResult


class KnowledgeEntry(Contract):
    topic: str
    protocol: str
    intents: tuple[Intent, ...]
    trigger_codes: tuple[str, ...]
    procedure: str
    verify_with: str


_KNOWLEDGE_BASE: Final = (
    KnowledgeEntry(
        topic="IPv4 Link & Default Route Triage",
        protocol="ARP / IPv4 Routing",
        intents=(Intent.CONNECTIVITY, Intent.DISCOVERY, Intent.OVERVIEW),
        trigger_codes=("no_active_interfaces", "no_default_route", "routing_no_default_gateway"),
        procedure=(
            "Verify physical/Wi-Fi link state first, then confirm DHCP lease or static IPv4 "
            "default gateway reachability before attributing failures to upstream DNS or TCP."
        ),
        verify_with="interfaces, route, arp, ping",
    ),
    KnowledgeEntry(
        topic="DNS Resolution vs Transport Isolation",
        protocol="DNS (UDP/TCP 53)",
        intents=(Intent.DNS, Intent.PERFORMANCE, Intent.OVERVIEW),
        trigger_codes=(
            "dns_isolated_failure",
            "dns_no_answer",
            "dns_slow_lookup",
            "dns_inconsistent_resolvers",
        ),
        procedure=(
            "Compare system resolver answers against authorized secondary resolvers; negative "
            "NXDOMAIN/NODATA responses differ from resolver timeouts or EAI_AGAIN errors."
        ),
        verify_with="dns, dns_compare",
    ),
    KnowledgeEntry(
        topic="TCP Handshake & Latency Bottlenecks",
        protocol="TCP / ICMP",
        intents=(Intent.CONNECTIVITY, Intent.PERFORMANCE),
        trigger_codes=(
            "tcp_connection_refused",
            "high_tcp_latency",
            "high_icmp_latency",
            "high_jitter",
            "icmp_packet_loss",
            "performance_packet_loss",
        ),
        procedure=(
            "Distinguish immediate TCP RST refusals (service port closed/filtered) from RTT "
            "inflation, jitter, or hop-level packet loss along the path."
        ),
        verify_with="tcp, ping, traceroute",
    ),
    KnowledgeEntry(
        topic="Interface Drops & Traffic Spikes",
        protocol="Link / Transport Counters",
        intents=(Intent.TRAFFIC, Intent.PERFORMANCE),
        trigger_codes=(
            "interface_errors_or_drops",
            "interface_packet_drops",
            "traffic_volume_spike",
            "traffic_incident_correlation",
        ),
        procedure=(
            "Correlate non-loopback byte throughput spikes with interface drop/error counters "
            "and established socket counts; aggregate counters cannot identify individual hosts."
        ),
        verify_with="interfaces, sockets",
    ),
    KnowledgeEntry(
        topic="Defensive Inventory & Service Drift",
        protocol="L2 ARP / Listening Sockets",
        intents=(Intent.SECURITY, Intent.DISCOVERY),
        trigger_codes=(
            "unexpected_device_observed",
            "service_inventory_change",
            "dns_response_divergence",
        ),
        procedure=(
            "Review newly observed neighbor IPs/MACs and listening socket changes with the "
            "network owner; ARP entries alone cannot distinguish benign DHCP churn from risk."
        ),
        verify_with="arp, sockets, dns_compare",
    ),
)


class NetworkKnowledgeAgent(SpecialistAgent):
    """Provides curated troubleshooting procedures separated from live observations."""

    def __init__(
        self,
        *,
        intent: Intent = Intent.OVERVIEW,
        finding_codes: tuple[str, ...] = (),
        prior_incidents: tuple[str, ...] = (),
    ) -> None:
        super().__init__(AgentRole.KNOWLEDGE)
        self._intent = intent
        self._finding_codes = set(finding_codes)
        self._prior_incidents = prior_incidents

    def retrieve(
        self,
        *,
        intent: Intent | None = None,
        finding_codes: tuple[str, ...] = (),
        prior_incidents: tuple[str, ...] = (),
    ) -> tuple[KnowledgeEntry, ...]:
        active_intent = intent or self._intent
        codes = set(finding_codes) or self._finding_codes
        matched: list[KnowledgeEntry] = []
        for entry in _KNOWLEDGE_BASE:
            if (codes and (codes & set(entry.trigger_codes))) or active_intent in entry.intents:
                matched.append(entry)
        return tuple(matched)

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        entries = self.retrieve()
        findings: list[SpecialistFinding] = [
            SpecialistFinding(
                specialist=self.role,
                code=f"knowledge_{idx + 1}",
                severity=Severity.INFO,
                statement=(
                    f"Documented procedure ({entry.protocol}): {entry.procedure} "
                    f"[Verify via: {entry.verify_with}]"
                ),
                evidence_ids=(),
                observed=False,
            )
            for idx, entry in enumerate(entries[:3])
        ]
        for idx, incident in enumerate(self._prior_incidents[:2]):
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code=f"prior_incident_{idx + 1}",
                    severity=Severity.INFO,
                    statement=f"Historical reference (unverified for current run): {incident}",
                    evidence_ids=(),
                    observed=False,
                )
            )
        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            metrics_summary={
                "knowledge_entries": len(entries),
                "prior_incidents": len(self._prior_incidents),
            },
        )
