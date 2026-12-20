"""Linux read-only networking platform adapter."""

import re
from ipaddress import IPv4Address
from pathlib import Path

from netra.tools.adapters.base import (
    DnsConfig,
    NeighborEntry,
    PingMetrics,
    RouteEntry,
    TracerouteHop,
)

_PING_STATS = re.compile(
    r"(\d+)\s+packets transmitted,\s+(\d+)\s+received,\s+([0-9.]+)%\s+packet loss"
)
_PING_RTT = re.compile(r"rtt\s+min/avg/max/mdev\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms")
_TRACE_LINE = re.compile(r"^\s*(\d+)\s+(\S+)(?:\s+([0-9.]+)\s+ms)?")


def _hex_le_to_ipv4(hex_word: str) -> str:
    raw = int(hex_word, 16)
    return str(IPv4Address(raw.to_bytes(4, "little")))


class LinuxAdapter:
    @property
    def os_name(self) -> str:
        return "linux"

    def routing_table(self) -> tuple[RouteEntry, ...]:
        limit = 64 * 1024
        with Path("/proc/net/route").open("rb") as table:
            data = table.read(limit + 1)
        rows = data.splitlines()
        header = b"Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT".split()
        if len(data) > limit or not rows or rows[0].split() != header:
            raise OSError("Unsupported routing table")
        entries: list[RouteEntry] = []
        for row in rows[1:]:
            fields = row.split()
            if (
                len(fields) != len(header)
                or not re.fullmatch(rb"[0-9a-fA-F]{4}", fields[3])
                or not all(re.fullmatch(rb"[0-9a-fA-F]{8}", fields[i]) for i in (1, 2, 7))
            ):
                raise OSError("Malformed routing table entry")
            iface = fields[0].decode("ascii", errors="replace")
            dest_hex = fields[1].decode("ascii")
            gw_hex = fields[2].decode("ascii")
            mask_hex = fields[7].decode("ascii")
            flags_int = int(fields[3], 16)
            is_default = (
                dest_hex == "00000000"
                and mask_hex == "00000000"
                and iface != "*"
                and bool(flags_int & 0x0001)
                and not bool(flags_int & 0x0200)
            )
            gateway = None if gw_hex == "00000000" else _hex_le_to_ipv4(gw_hex)
            entries.append(
                RouteEntry(
                    destination=_hex_le_to_ipv4(dest_hex),
                    gateway=gateway,
                    interface=iface,
                    flags=f"0x{flags_int:04x}",
                    is_default=is_default,
                )
            )
        return tuple(entries)

    def default_gateway(self) -> tuple[bool, str | None, str | None]:
        for entry in self.routing_table():
            if entry.is_default:
                return True, entry.gateway, entry.interface
        return False, None, None

    def arp_table(self) -> tuple[NeighborEntry, ...]:
        limit = 64 * 1024
        with Path("/proc/net/arp").open("rb") as table:
            data = table.read(limit + 1)
        if len(data) > limit:
            raise OSError("Oversized ARP table")
        lines = data.decode("utf-8", errors="replace").splitlines()
        if not lines:
            return ()
        neighbors: list[NeighborEntry] = []
        for line in lines[1:]:
            cols = line.split()
            if len(cols) < 6:
                continue
            ip_str, flags_str, mac_str, iface = cols[0], cols[2], cols[3], cols[5]
            IPv4Address(ip_str)
            complete = flags_str != "0x0" and mac_str != "00:00:00:00:00:00"
            neighbors.append(
                NeighborEntry(
                    ip_address=ip_str,
                    mac_address=mac_str.lower() if complete else None,
                    interface=iface,
                    complete=complete,
                )
            )
        return tuple(neighbors)

    def dns_config(self) -> DnsConfig:
        text = Path("/etc/resolv.conf").read_text(encoding="utf-8")
        nameservers: list[str] = []
        search: list[str] = []
        for line in text.splitlines():
            stripped = line.split("#", 1)[0].split(";", 1)[0].strip()
            if not stripped:
                continue
            parts = stripped.split()
            if parts[0] == "nameserver" and len(parts) >= 2 and parts[1] not in nameservers:
                nameservers.append(parts[1])
            elif parts[0] in {"search", "domain"} and len(parts) >= 2:
                for dom in parts[1:]:
                    if dom not in search:
                        search.append(dom)
        return DnsConfig(nameservers=tuple(nameservers), search_domains=tuple(search))

    def ping_args(self, target: str, *, count: int = 3, timeout_s: int = 2) -> tuple[str, ...]:
        return ("/bin/ping", "-n", "-c", str(count), "-W", str(timeout_s), target)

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
        return ("traceroute", "-n", "-m", str(max_hops), "-w", "2", target)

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
