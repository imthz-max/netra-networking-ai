"""Read-only routing table, ARP cache, and optional authorized Nmap discovery."""

import re
from ipaddress import IPv4Address, IPv4Network

from pydantic import Field, field_validator

from netra.config import Contract
from netra.tools.adapters import NeighborEntry, RouteEntry, get_platform_adapter, run_command

_NMAP_UP = re.compile(r"^Host:\s+(\d+\.\d+\.\d+\.\d+)\s+.*Status:\s+Up")


class RouteTableOutput(Contract):
    default_route: bool
    gateway_ip: str | None = Field(default=None, repr=False)
    default_interface: str | None = Field(default=None, repr=False)
    routes: tuple[RouteEntry, ...] = ()


class ArpTableOutput(Contract):
    neighbors: tuple[NeighborEntry, ...] = ()


class SubnetDiscoveryInput(Contract):
    subnet: str = Field(min_length=9, max_length=32, repr=False)

    @field_validator("subnet")
    @classmethod
    def valid_cidr(cls, value: str) -> str:
        network = IPv4Network(value.strip(), strict=False)
        if network.prefixlen < 20:
            raise ValueError("Subnet discovery is bounded to /20 or smaller private subnets")
        return str(network)


class NmapDiscoveryOutput(Contract):
    subnet: str = Field(repr=False)
    hosts: tuple[str, ...] = Field(default=(), repr=False)


def inspect_routes() -> RouteTableOutput:
    adapter = get_platform_adapter()
    present, gateway_ip, default_iface = adapter.default_gateway()
    try:
        routes = adapter.routing_table()
    except OSError:
        routes = ()
    return RouteTableOutput(
        default_route=present,
        gateway_ip=gateway_ip,
        default_interface=default_iface,
        routes=routes,
    )


def inspect_arp() -> ArpTableOutput:
    adapter = get_platform_adapter()
    return ArpTableOutput(neighbors=adapter.arp_table())


def nmap_discover(params: SubnetDiscoveryInput) -> NmapDiscoveryOutput:
    code, out, err = run_command(
        ("nmap", "-sn", "-n", "-oG", "-", params.subnet),
        timeout=15,
        max_bytes=65_536,
    )
    if code != 0 and not out:
        raise OSError(f"Nmap discovery failed: {err.strip() or 'unavailable'}")
    hosts: list[str] = []
    for line in out.splitlines():
        match = _NMAP_UP.match(line.strip())
        if match:
            hosts.append(str(IPv4Address(match.group(1))))
    return NmapDiscoveryOutput(subnet=params.subnet, hosts=tuple(sorted(set(hosts))))
