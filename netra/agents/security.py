"""Layer 3 Defensive Security Agent: unexpected devices, socket patterns, and DNS drift."""

from collections.abc import Mapping
from uuid import UUID

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.config import AuthorizationScope, Targets
from netra.policies.permissions import is_authorized_target
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.schemas.network import DeviceRecord
from netra.tools.contracts import ToolResult


class DefensiveSecurityAgent(SpecialistAgent):
    """Strictly read-only defensive security analysis backed by observed evidence."""

    def __init__(
        self,
        *,
        authorization: AuthorizationScope | None = None,
        targets: Targets | None = None,
        known_devices: Mapping[str, DeviceRecord] | None = None,
        expected_listening_count: int | None = None,
    ) -> None:
        super().__init__(AgentRole.SECURITY)
        self._auth = authorization or AuthorizationScope()
        self._targets = targets or Targets()
        self._known = dict(known_devices or {})
        self._expected_listening = expected_listening_count

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        relevant = {"arp", "nmap_discovery", "sockets", "dns_compare"}
        missing = self.collect_missing(results, relevant)
        findings: list[SpecialistFinding] = []
        recommended: list[str] = []
        summary: dict[str, str | int | float | bool] = {}

        observed_devices: list[tuple[str, UUID]] = []
        arp_res = self.latest_ok(results, "arp")
        if arp_res and arp_res.data:
            for entry in self.get_list(arp_res.data, "neighbors"):
                if isinstance(entry, dict) and entry.get("complete", True):
                    ip = entry.get("ip_address")
                    if isinstance(ip, str):
                        observed_devices.append((ip, arp_res.id))

        nmap_res = self.latest_ok(results, "nmap_discovery")
        if nmap_res and nmap_res.data:
            for ip in self.get_list(nmap_res.data, "hosts"):
                if isinstance(ip, str):
                    observed_devices.append((ip, nmap_res.id))

        unexpected_ips: list[str] = []
        unexpected_ev_ids: list[UUID] = []
        for ip, ev_id in observed_devices:
            if ip == "127.0.0.1":
                continue
            known = ip in self._known
            authorized = is_authorized_target(ip, self._auth, self._targets)
            if not known and not authorized:
                if ip not in unexpected_ips:
                    unexpected_ips.append(ip)
                if ev_id not in unexpected_ev_ids:
                    unexpected_ev_ids.append(ev_id)

        summary["unexpected_devices"] = len(unexpected_ips)
        if unexpected_ips:
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="unexpected_device_observed",
                    severity=Severity.WARNING,
                    statement=(
                        f"Observed {len(unexpected_ips)} device(s) absent from authorized/known "
                        "device inventories."
                    ),
                    evidence_ids=tuple(unexpected_ev_ids),
                )
            )

        sock_res = self.latest_ok(results, "sockets")
        if sock_res and sock_res.data:
            listening = self.get_int(sock_res.data, "listening")
            established = self.get_int(sock_res.data, "established")
            summary["listening_sockets"] = listening
            summary["established_sockets"] = established
            if self._expected_listening is not None and listening > self._expected_listening:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="service_inventory_change",
                        severity=Severity.WARNING,
                        statement=(
                            f"Listening socket count ({listening}) exceeds expected service "
                            f"inventory ({self._expected_listening})."
                        ),
                        evidence_ids=(sock_res.id,),
                    )
                )
            if established >= 150:
                findings.append(
                    SpecialistFinding(
                        specialist=self.role,
                        code="unusual_connection_volume",
                        severity=Severity.WARNING,
                        statement=(
                            f"High established connection count ({established}) observed on host."
                        ),
                        evidence_ids=(sock_res.id,),
                    )
                )

        cmp_res = self.latest_ok(results, "dns_compare")
        if cmp_res and cmp_res.data and cmp_res.data.get("consistent") is False:
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="dns_response_divergence",
                    severity=Severity.WARNING,
                    statement=(
                        "Authorized resolvers returned divergent DNS responses; review for "
                        "split-DNS, CDN steering, or resolver tampering."
                    ),
                    evidence_ids=(cmp_res.id,),
                )
            )

        checked_ev_ids = tuple(
            r.id for r in (arp_res, nmap_res, sock_res, cmp_res) if r is not None
        )
        if checked_ev_ids and not findings:
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="no_defensive_anomalies_observed",
                    severity=Severity.INFO,
                    statement="No unexpected devices, service changes, or DNS divergence observed.",
                    evidence_ids=checked_ev_ids,
                )
            )
        if not arp_res:
            recommended.append("arp")
        if not sock_res:
            recommended.append("sockets")

        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            missing_evidence=tuple(missing),
            recommended_tools=tuple(recommended),
            metrics_summary=summary,
        )
