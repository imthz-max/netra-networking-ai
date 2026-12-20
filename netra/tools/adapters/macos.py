"""macOS (Darwin) read-only networking platform adapter."""

import re
from ipaddress import IPv4Address

from netra.tools.adapters.base import (
    DnsConfig,
    NeighborEntry,
    PingMetrics,
    RouteEntry,
    TracerouteHop,
    run_command,
)

_MAC_ARP_LINE = re.compile(
    r"^\?\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+|\(incomplete\))\s+on\s+(\S+)"
)
_PING_STATS = re.compile(
    r"(\d+)\s+packets transmitted,\s+(\d+)\s+packets received,\s+([0-9.]+)%\s+packet loss"
)
_PING_RTT = re.compile(
    r"round-trip\s+min/avg/max/stddev\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms"
)
_TRACE_LINE = re.compile(r"^\s*(\d+)\s+(\S+)(?:\s+([0-9.]+)\s+ms)?")


class MacOSAdapter:
    @property
    def os_name(self) -> str:
        return "darwin"

    def default_gateway(self) -> tuple[bool, str | None, str | None]:
        code, out, err = run_command(("/sbin/route", "-n", "get", "-inet", "default"), timeout=3)
        if not out and err.strip() == "route: writing to routing socket: not in table":
            return False, None, None
        if code != 0 or err:
            raise OSError("Route inspection unavailable")
        fields: dict[str, str] = {}
        for line in out.splitlines():
            key, _, val = line.strip().partition(":")
            if key in {"destination", "mask", "flags", "gateway", "interface"}:
                fields[key] = val.strip()
        flags = re.fullmatch(r"<([a-zA-Z0-9_,]+)>", fields.get("flags", ""))
        if not flags or fields.get("destination") not in {"default", "0.0.0.0"}:
            raise OSError("Malformed route response")
        labels = set(flags.group(1).split(","))
        present = (
            fields.get("mask", "default") in {"default", "0.0.0.0"}
            and "UP" in labels
            and labels.isdisjoint({"REJECT", "BLACKHOLE", "HOST"})
        )
        gateway: str | None = None
        if present and "gateway" in fields:
            try:
                gateway = str(IPv4Address(fields["gateway"]))
            except ValueError:
                gateway = None
        return present, gateway, fields.get("interface")

    def routing_table(self) -> tuple[RouteEntry, ...]:
        code, out, err = run_command(("/usr/sbin/netstat", "-rn", "-f", "inet"), timeout=3)
        if code != 0:
            raise OSError(f"netstat failed: {err.strip() or 'unavailable'}")
        entries: list[RouteEntry] = []
        in_table = False
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.startswith("Destination"):
                in_table = True
                continue
            if not in_table or not stripped:
                continue
            if stripped.startswith("Internet6"):
                break
            cols = stripped.split()
            if len(cols) < 4:
                continue
            dest, gw, flags, iface = cols[0], cols[1], cols[2], cols[3]
            entries.append(
                RouteEntry(
                    destination=dest,
                    gateway=None if gw.startswith("link#") else gw,
                    interface=iface,
                    flags=flags,
                    is_default=dest in {"default", "0.0.0.0"},
                )
            )
        return tuple(entries)

    def arp_table(self) -> tuple[NeighborEntry, ...]:
        code, out, err = run_command(("/usr/sbin/arp", "-an"), timeout=3)
        if code != 0:
            raise OSError(f"arp failed: {err.strip() or 'unavailable'}")
        neighbors: list[NeighborEntry] = []
        for line in out.splitlines():
            match = _MAC_ARP_LINE.match(line.strip())
            if not match:
                continue
            ip_str, mac_raw, iface = match.groups()
            IPv4Address(ip_str)
            complete = mac_raw != "(incomplete)"
            neighbors.append(
                NeighborEntry(
                    ip_address=ip_str,
                    mac_address=mac_raw.lower() if complete else None,
                    interface=iface,
                    complete=complete,
                )
            )
        return tuple(neighbors)

    def dns_config(self) -> DnsConfig:
        code, out, err = run_command(("/usr/sbin/scutil", "--dns"), timeout=3)
        if code != 0:
            raise OSError(f"scutil --dns failed: {err.strip() or 'unavailable'}")
        nameservers: list[str] = []
        search: list[str] = []
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.startswith("nameserver["):
                _, _, value = stripped.partition(":")
                ns = value.strip()
                if ns and ns not in nameservers:
                    nameservers.append(ns)
            elif stripped.startswith("search domain["):
                _, _, value = stripped.partition(":")
                dom = value.strip()
                if dom and dom not in search:
                    search.append(dom)
        return DnsConfig(nameservers=tuple(nameservers), search_domains=tuple(search))

    def ping_args(self, target: str, *, count: int = 3, timeout_s: int = 2) -> tuple[str, ...]:
        return ("/sbin/ping", "-n", "-c", str(count), "-W", str(timeout_s * 1000), target)

    def parse_ping(self, target: str, stdout: str) -> PingMetrics:
        stats = _PING_STATS.search(stdout)
        if not stats:
            raise ValueError("Unable to parse ping summary")
        tx, rx = int(stats.group(1)), int(stats.group(2))
        loss = float(stats.group(3))
        rtt = _PING_RTT.search(stdout)
        if rtt:
            return PingMetrics(
                target=target,
                transmitted=tx,
                received=rx,
                packet_loss_pct=loss,
                min_ms=float(rtt.group(1)),
                avg_ms=float(rtt.group(2)),
                max_ms=float(rtt.group(3)),
                jitter_ms=float(rtt.group(4)),
            )
        return PingMetrics(target=target, transmitted=tx, received=rx, packet_loss_pct=loss)

    def traceroute_args(self, target: str, *, max_hops: int = 12) -> tuple[str, ...]:
        return ("/usr/sbin/traceroute", "-n", "-m", str(max_hops), "-w", "2", target)

    def parse_traceroute(self, stdout: str) -> tuple[TracerouteHop, ...]:
        hops: list[TracerouteHop] = []
        for line in stdout.splitlines():
            match = _TRACE_LINE.match(line)
            if not match:
                continue
            hop_num = int(match.group(1))
            addr = match.group(2)
            rtt = float(match.group(3)) if match.group(3) else None
            hops.append(
                TracerouteHop(hop=hop_num, address=None if addr == "*" else addr, rtt_ms=rtt)
            )
        return tuple(hops)
