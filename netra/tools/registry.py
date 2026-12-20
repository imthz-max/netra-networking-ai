"""Centralized, allowlisted tool registry with schema, risk, OS, and audit metadata."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum, auto
from typing import Literal

from pydantic import Field

from netra.config import Contract
from netra.schemas.common import RiskLevel
from netra.tools.connectivity import (
    HttpCheckInput,
    HttpCheckOutput,
    PingInput,
    PingOutput,
    TcpOutput,
    TcpTargetInput,
    TracerouteInput,
    TracerouteOutput,
)
from netra.tools.dns import DnsCompareInput, DnsCompareOutput, DnsLookupInput, DnsLookupOutput
from netra.tools.interfaces import EmptyInput, InterfaceDetailOutput
from netra.tools.topology import (
    ArpTableOutput,
    NmapDiscoveryOutput,
    RouteTableOutput,
    SubnetDiscoveryInput,
)
from netra.tools.traffic import OptionalAdapterInput, OptionalAdapterOutput, SocketSummaryOutput


class ToolName(StrEnum):
    INTERFACES = auto()
    ROUTE = auto()
    ARP = auto()
    SOCKETS = auto()
    DNS = auto()
    DNS_COMPARE = auto()
    TCP = auto()
    PING = auto()
    TRACEROUTE = auto()
    HTTP_CHECK = auto()
    NMAP_DISCOVERY = auto()
    SCAPY_CAPTURE = auto()
    SNMP_READ = auto()
    NETMIKO_READ = auto()
    IPERF3_TEST = auto()


class ToolMetadata(Contract):
    name: ToolName
    description: str
    input_schema: dict[str, object]
    output_schema: dict[str, object]
    risk_classification: RiskLevel
    required_permissions: tuple[str, ...]
    supported_os: tuple[Literal["darwin", "linux"], ...]
    timeout_seconds: int = Field(ge=1, le=60)
    max_bytes: int = Field(ge=256, le=262_144)
    error_handling: str
    audit_metadata: dict[str, str]
    capability: str | None = None


@dataclass(frozen=True)
class ToolEntry:
    metadata: ToolMetadata
    input_model: type[Contract]
    output_model: type[Contract]
    extract_targets: Callable[[Contract], tuple[str, ...]]


def _no_targets(_: Contract) -> tuple[str, ...]:
    return ()


def _target_attr(attr: str) -> Callable[[Contract], tuple[str, ...]]:
    def _extract(params: Contract) -> tuple[str, ...]:
        val = getattr(params, attr)
        return (str(val),) if val is not None else ()

    return _extract


def _dns_compare_targets(params: Contract) -> tuple[str, ...]:
    assert isinstance(params, DnsCompareInput)
    return (params.hostname, *params.resolvers)


def _entry(
    *,
    name: ToolName,
    description: str,
    input_model: type[Contract],
    output_model: type[Contract],
    risk: RiskLevel,
    permissions: tuple[str, ...],
    timeout_seconds: int,
    max_bytes: int = 65_536,
    error_handling: str,
    capability: str | None = None,
    extract_targets: Callable[[Contract], tuple[str, ...]] = _no_targets,
) -> ToolEntry:
    return ToolEntry(
        metadata=ToolMetadata(
            name=name,
            description=description,
            input_schema=input_model.model_json_schema(),
            output_schema=output_model.model_json_schema(),
            risk_classification=risk,
            required_permissions=permissions,
            supported_os=("darwin", "linux"),
            timeout_seconds=timeout_seconds,
            max_bytes=max_bytes,
            error_handling=error_handling,
            audit_metadata={"tool": name.value, "risk": risk.value, "mode": "read_only"},
            capability=capability,
        ),
        input_model=input_model,
        output_model=output_model,
        extract_targets=extract_targets,
    )


class ToolRegistry:
    """Closed registry of allowlisted diagnostic tools."""

    def __init__(self) -> None:
        entries = (
            _entry(
                name=ToolName.INTERFACES,
                description="Inspect local non-loopback network interfaces and counters via psutil",
                input_model=EmptyInput,
                output_model=InterfaceDetailOutput,
                risk=RiskLevel.PASSIVE,
                permissions=("passive",),
                timeout_seconds=3,
                error_handling="Raises OSError if counters or stats are missing or negative",
            ),
            _entry(
                name=ToolName.ROUTE,
                description="Inspect IPv4 default gateway and routing table on macOS/Linux",
                input_model=EmptyInput,
                output_model=RouteTableOutput,
                risk=RiskLevel.PASSIVE,
                permissions=("passive",),
                timeout_seconds=4,
                error_handling="Reports unavailable on unsupported OS or missing route utility",
            ),
            _entry(
                name=ToolName.ARP,
                description="Inspect local read-only ARP / neighbor table",
                input_model=EmptyInput,
                output_model=ArpTableOutput,
                risk=RiskLevel.PASSIVE,
                permissions=("passive",),
                timeout_seconds=4,
                error_handling="Reports unavailable when ARP table or arp utility is inaccessible",
            ),
            _entry(
                name=ToolName.SOCKETS,
                description="Summarize local inet socket states via psutil",
                input_model=EmptyInput,
                output_model=SocketSummaryOutput,
                risk=RiskLevel.PASSIVE,
                permissions=("passive",),
                timeout_seconds=3,
                error_handling="Maps psutil.AccessDenied to denied status",
            ),
            _entry(
                name=ToolName.DNS,
                description="Resolve one authorized ASCII hostname via the system resolver",
                input_model=DnsLookupInput,
                output_model=DnsLookupOutput,
                risk=RiskLevel.ACTIVE_READ_ONLY,
                permissions=("authorized_target",),
                timeout_seconds=4,
                max_bytes=8192,
                error_handling="NXDOMAIN/NODATA -> resolved=False; EAI_AGAIN/timeouts fail cleanly",
                extract_targets=_target_attr("hostname"),
            ),
            _entry(
                name=ToolName.DNS_COMPARE,
                description="Compare DNS A responses across authorized resolvers",
                input_model=DnsCompareInput,
                output_model=DnsCompareOutput,
                risk=RiskLevel.ACTIVE_READ_ONLY,
                permissions=("authorized_target", "allowed_resolvers"),
                timeout_seconds=6,
                max_bytes=16_384,
                error_handling="Captures per-resolver errors individually without fabrication",
                extract_targets=_dns_compare_targets,
            ),
            _entry(
                name=ToolName.TCP,
                description="Measure payloadless TCP handshake against an authorized IPv4/port",
                input_model=TcpTargetInput,
                output_model=TcpOutput,
                risk=RiskLevel.ACTIVE_READ_ONLY,
                permissions=("authorized_target",),
                timeout_seconds=4,
                max_bytes=4096,
                error_handling="ConnectionRefusedError -> connected=False; timeout -> timeout",
                extract_targets=_target_attr("host"),
            ),
            _entry(
                name=ToolName.PING,
                description="Measure authorized ICMP RTT, packet loss, and jitter",
                input_model=PingInput,
                output_model=PingOutput,
                risk=RiskLevel.ACTIVE_READ_ONLY,
                permissions=("authorized_target",),
                timeout_seconds=15,
                max_bytes=16_384,
                error_handling="Missing ping binary returns informative unavailable status",
                extract_targets=_target_attr("target"),
            ),
            _entry(
                name=ToolName.TRACEROUTE,
                description="Trace authorized IPv4 path hops without DNS reverse lookups",
                input_model=TracerouteInput,
                output_model=TracerouteOutput,
                risk=RiskLevel.ACTIVE_READ_ONLY,
                permissions=("authorized_target",),
                timeout_seconds=18,
                max_bytes=32_768,
                error_handling="Missing traceroute binary returns informative unavailable status",
                extract_targets=_target_attr("target"),
            ),
            _entry(
                name=ToolName.HTTP_CHECK,
                description="Perform read-only HEAD request against an authorized HTTP(S) URL",
                input_model=HttpCheckInput,
                output_model=HttpCheckOutput,
                risk=RiskLevel.ACTIVE_READ_ONLY,
                permissions=("authorized_target",),
                timeout_seconds=6,
                max_bytes=4096,
                error_handling="Disables redirects and env proxies; timeouts map to timeout status",
                extract_targets=_target_attr("host"),
            ),
            _entry(
                name=ToolName.NMAP_DISCOVERY,
                description="Optional authorized ping-sweep discovery on a private subnet",
                input_model=SubnetDiscoveryInput,
                output_model=NmapDiscoveryOutput,
                risk=RiskLevel.RESTRICTED,
                permissions=("allow_active_discovery", "authorized_subnet", "human_approval"),
                timeout_seconds=18,
                error_handling="Fails informatively if nmap binary is missing or unapproved",
                capability="active_discovery",
                extract_targets=_target_attr("subnet"),
            ),
            _entry(
                name=ToolName.SCAPY_CAPTURE,
                description="Optional read-only packet capture capability check/summary",
                input_model=OptionalAdapterInput,
                output_model=OptionalAdapterOutput,
                risk=RiskLevel.RESTRICTED,
                permissions=("allow_packet_capture", "authorized_target", "human_approval"),
                timeout_seconds=10,
                max_bytes=8192,
                error_handling="Reports unavailable informatively when scapy is not installed",
                capability="packet_capture",
                extract_targets=_target_attr("target"),
            ),
            _entry(
                name=ToolName.SNMP_READ,
                description="Optional read-only SNMP sysUpTime query for authorized targets",
                input_model=OptionalAdapterInput,
                output_model=OptionalAdapterOutput,
                risk=RiskLevel.RESTRICTED,
                permissions=("allow_active_discovery", "authorized_target", "human_approval"),
                timeout_seconds=8,
                max_bytes=8192,
                error_handling="Reports unavailable informatively when snmpget/pysnmp is missing",
                capability="active_discovery",
                extract_targets=_target_attr("target"),
            ),
            _entry(
                name=ToolName.NETMIKO_READ,
                description="Optional read-only network device adapter availability check",
                input_model=OptionalAdapterInput,
                output_model=OptionalAdapterOutput,
                risk=RiskLevel.RESTRICTED,
                permissions=("allow_active_discovery", "authorized_target", "human_approval"),
                timeout_seconds=8,
                max_bytes=8192,
                error_handling="Reports unavailable informatively when netmiko is not installed",
                capability="active_discovery",
                extract_targets=_target_attr("target"),
            ),
            _entry(
                name=ToolName.IPERF3_TEST,
                description="Optional authorized iPerf3 throughput probe to a private endpoint",
                input_model=OptionalAdapterInput,
                output_model=OptionalAdapterOutput,
                risk=RiskLevel.RESTRICTED,
                permissions=("allow_active_discovery", "authorized_target", "human_approval"),
                timeout_seconds=12,
                max_bytes=16_384,
                error_handling="Reports unavailable informatively when iperf3 is not installed",
                capability="active_discovery",
                extract_targets=_target_attr("target"),
            ),
        )
        self._entries: dict[ToolName, ToolEntry] = {item.metadata.name: item for item in entries}

    def get(self, name: ToolName) -> ToolEntry:
        if not isinstance(name, ToolName) or name not in self._entries:
            raise ValueError("Unknown tool")
        return self._entries[name]

    def list_metadata(self) -> tuple[ToolMetadata, ...]:
        return tuple(item.metadata for item in self._entries.values())

    def names(self) -> tuple[ToolName, ...]:
        return tuple(self._entries)


TOOL_REGISTRY = ToolRegistry()
