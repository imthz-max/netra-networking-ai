"""Layer 3 Discovery Agent: authorized device inventory and observed/inferred topology."""

import importlib
import importlib.util
from collections.abc import Mapping
from typing import cast
from uuid import UUID

from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.config import AuthorizationScope, Targets
from netra.policies.permissions import is_authorized_target
from netra.schemas.agents import AgentRole
from netra.schemas.common import Severity
from netra.schemas.network import DeviceRecord, TopologyGraph, TopologyLink
from netra.tools.contracts import ToolResult


def to_networkx_graph(topology: TopologyGraph) -> object | None:
    """Convert TopologyGraph into a networkx.DiGraph when networkx is installed."""
    if importlib.util.find_spec("networkx") is None:
        return None
    nx = importlib.import_module("networkx")
    graph = nx.DiGraph()
    for dev in topology.devices:
        graph.add_node(
            str(dev.id),
            ip=dev.ip_address,
            role=dev.role,
            authorized=dev.authorized,
            reachable=dev.reachable,
        )
    for link in topology.links:
        graph.add_edge(
            str(link.source_id),
            str(link.target_id),
            link_type=link.link_type,
            link_source=link.link_source,
            latency_ms=link.latency_ms,
        )
    return cast(object, graph)


class DiscoveryAgent(SpecialistAgent):
    """Builds authorized device inventory, subnet views, and topology representations."""

    def __init__(
        self,
        *,
        authorization: AuthorizationScope | None = None,
        targets: Targets | None = None,
        known_devices: Mapping[str, DeviceRecord] | None = None,
    ) -> None:
        super().__init__(AgentRole.DISCOVERY)
        self._auth = authorization or AuthorizationScope()
        self._targets = targets or Targets()
        self._known = dict(known_devices or {})

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        relevant = {
            "interfaces",
            "route",
            "arp",
            "nmap_discovery",
            "dns",
            "dns_compare",
            "tcp",
            "traceroute",
        }
        missing = self.collect_missing(results, relevant)
        findings: list[SpecialistFinding] = []
        recommended: list[str] = []

        devices_by_ip: dict[str, DeviceRecord] = {}
        links: list[TopologyLink] = []
        subnets: list[str] = list(self._auth.allowed_subnets)
        observed_ips: set[str] = set()

        host_node = DeviceRecord(
            ip_address="127.0.0.1", hostname="localhost", role="host", authorized=True
        )
        devices_by_ip["127.0.0.1"] = host_node

        def ensure_device(
            ip: str,
            *,
            role: str = "unknown",
            mac: str | None = None,
            hostname: str | None = None,
            reachable: bool = True,
        ) -> DeviceRecord:
            if ip in devices_by_ip:
                existing = devices_by_ip[ip]
                updates: dict[str, object] = {}
                if mac and not existing.mac_address:
                    updates["mac_address"] = mac
                if hostname and not existing.hostname:
                    updates["hostname"] = hostname
                if existing.role == "unknown" and role != "unknown":
                    updates["role"] = role
                if updates:
                    updated = existing.model_copy(update=updates)
                    devices_by_ip[ip] = updated
                    return updated
                return existing
            authorized = is_authorized_target(ip, self._auth, self._targets)
            created = DeviceRecord(
                ip_address=ip,
                mac_address=mac,
                hostname=hostname,
                role=role,  # type: ignore[arg-type]
                authorized=authorized,
                reachable=reachable,
            )
            devices_by_ip[ip] = created
            return created

        iface_res = self.latest_ok(results, "interfaces")
        up_count = 0
        total_count = 0
        if iface_res and iface_res.data:
            up_count = self.get_int(iface_res.data, "interfaces_up")
            total_count = self.get_int(iface_res.data, "interfaces_total")
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="interfaces_up" if up_count > 0 else "no_active_interfaces",
                    severity=Severity.INFO if up_count > 0 else Severity.CRITICAL,
                    statement=f"{up_count} of {total_count} non-loopback interfaces are active.",
                    evidence_ids=(iface_res.id,),
                )
            )

        route_res = self.latest_ok(results, "route")
        gateway_ip: str | None = None
        if route_res and route_res.data:
            has_default = bool(route_res.data.get("default_route"))
            raw_gw = route_res.data.get("gateway_ip")
            gateway_ip = raw_gw if isinstance(raw_gw, str) else None
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="default_route_present" if has_default else "no_default_route",
                    severity=Severity.INFO if has_default else Severity.WARNING,
                    statement=(
                        f"IPv4 default route observed via gateway {gateway_ip or 'direct link'}."
                        if has_default
                        else "No usable IPv4 default route observed."
                    ),
                    evidence_ids=(route_res.id,),
                )
            )
            if gateway_ip:
                gw_node = ensure_device(gateway_ip, role="gateway")
                observed_ips.add(gateway_ip)
                links.append(
                    TopologyLink(
                        source_id=host_node.id,
                        target_id=gw_node.id,
                        link_type="default_route",
                        link_source="observed",
                        evidence_id=route_res.id,
                    )
                )
            for route_row in self.get_list(route_res.data, "routes"):
                if isinstance(route_row, dict):
                    dest = route_row.get("destination")
                    if isinstance(dest, str) and "/" in dest and dest not in subnets:
                        subnets.append(dest)

        arp_res = self.latest_ok(results, "arp")
        if arp_res and arp_res.data:
            complete_count = 0
            for neighbor in self.get_list(arp_res.data, "neighbors"):
                if not isinstance(neighbor, dict) or not isinstance(
                    neighbor.get("ip_address"), str
                ):
                    continue
                ip = neighbor["ip_address"]
                complete = bool(neighbor.get("complete", True))
                mac = (
                    neighbor.get("mac_address")
                    if isinstance(neighbor.get("mac_address"), str)
                    else None
                )
                role = "gateway" if ip == gateway_ip else "unknown"
                node = ensure_device(ip, role=role, mac=mac, reachable=complete)
                if complete:
                    complete_count += 1
                    observed_ips.add(ip)
                    links.append(
                        TopologyLink(
                            source_id=host_node.id,
                            target_id=node.id,
                            link_type="l2_neighbor",
                            link_source="observed",
                            evidence_id=arp_res.id,
                        )
                    )
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="arp_neighbors_observed",
                    severity=Severity.INFO,
                    statement=f"Observed {complete_count} complete local ARP neighbor entries.",
                    evidence_ids=(arp_res.id,),
                )
            )

        nmap_res = self.latest_ok(results, "nmap_discovery")
        if nmap_res and nmap_res.data:
            discovered_hosts: list[str] = []
            for host in self.get_list(nmap_res.data, "hosts"):
                if isinstance(host, str):
                    discovered_hosts.append(host)
                    node = ensure_device(host, role="gateway" if host == gateway_ip else "host")
                    observed_ips.add(host)
                    links.append(
                        TopologyLink(
                            source_id=host_node.id,
                            target_id=node.id,
                            link_type="l2_neighbor",
                            link_source="observed",
                            evidence_id=nmap_res.id,
                        )
                    )
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="authorized_hosts_discovered",
                    severity=Severity.INFO,
                    statement=f"Authorized discovery reported {len(discovered_hosts)} live hosts.",
                    evidence_ids=(nmap_res.id,),
                )
            )

        tcp_res = self.latest_ok(results, "tcp")
        if tcp_res and tcp_res.data:
            svc_ip = tcp_res.data.get("host")
            if isinstance(svc_ip, str):
                lat = tcp_res.data.get("latency_ms")
                svc_node = ensure_device(
                    svc_ip, role="service", reachable=bool(tcp_res.data.get("connected"))
                )
                links.append(
                    TopologyLink(
                        source_id=host_node.id,
                        target_id=svc_node.id,
                        link_type="tcp_service",
                        link_source="observed",
                        latency_ms=float(lat) if isinstance(lat, int | float) else None,
                        evidence_id=tcp_res.id,
                    )
                )

        cmp_res = self.latest_ok(results, "dns_compare")
        if cmp_res and cmp_res.data:
            for ans in self.get_list(cmp_res.data, "answers"):
                if isinstance(ans, dict) and isinstance(ans.get("resolver"), str):
                    res_ip = ans["resolver"]
                    res_node = ensure_device(
                        res_ip, role="resolver", reachable=ans.get("error") is None
                    )
                    rtt = ans.get("dns_ms")
                    links.append(
                        TopologyLink(
                            source_id=host_node.id,
                            target_id=res_node.id,
                            link_type="dns_resolver",
                            link_source="observed",
                            latency_ms=float(rtt) if isinstance(rtt, int | float) else None,
                            evidence_id=cmp_res.id,
                        )
                    )

        trace_res = self.latest_ok(results, "traceroute")
        if trace_res and trace_res.data:
            prev_id: UUID = host_node.id
            for hop_entry in self.get_list(trace_res.data, "hops"):
                if not isinstance(hop_entry, dict):
                    continue
                addr = hop_entry.get("address")
                hop_num = self.get_int(hop_entry, "hop", 1)
                if not isinstance(addr, str):
                    continue
                hop_node = ensure_device(addr, role="gateway" if hop_num == 1 else "unknown")
                rtt = hop_entry.get("rtt_ms")
                links.append(
                    TopologyLink(
                        source_id=prev_id,
                        target_id=hop_node.id,
                        link_type="hop",
                        link_source="observed" if hop_num == 1 else "inferred",
                        latency_ms=float(rtt) if isinstance(rtt, int | float) else None,
                        evidence_id=trace_res.id,
                    )
                )
                prev_id = hop_node.id

        appeared = tuple(sorted(ip for ip in observed_ips if ip not in self._known))
        disappeared = tuple(
            sorted(ip for ip in self._known if ip != "127.0.0.1" and ip not in observed_ips)
        )
        inv_ref = arp_res or nmap_res or route_res
        if self._known and appeared and inv_ref is not None:
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="device_appeared",
                    severity=Severity.INFO,
                    statement=(
                        f"{len(appeared)} new network device(s) observed since last inventory."
                    ),
                    evidence_ids=(inv_ref.id,),
                )
            )
        if self._known and disappeared and inv_ref is not None:
            findings.append(
                SpecialistFinding(
                    specialist=self.role,
                    code="device_disappeared",
                    severity=Severity.WARNING,
                    statement=(
                        f"{len(disappeared)} previously known device(s) are no longer observed."
                    ),
                    evidence_ids=(inv_ref.id,),
                )
            )
        if not arp_res and not nmap_res:
            recommended.append("arp")

        topology = TopologyGraph(
            devices=tuple(devices_by_ip.values()),
            links=tuple(links),
            subnets=tuple(subnets),
            appeared_ips=appeared,
            disappeared_ips=disappeared,
        )
        return SpecialistReport(
            specialist=self.role,
            findings=tuple(findings),
            missing_evidence=tuple(missing),
            recommended_tools=tuple(recommended),
            topology=topology,
            metrics_summary={
                "device_count": len(topology.devices),
                "link_count": len(topology.links),
                "interfaces_up": up_count,
                "interfaces_total": total_count,
                "appeared_count": len(appeared),
                "disappeared_count": len(disappeared),
            },
        )
