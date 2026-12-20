"""Local snapshots only. Discard interface names, addresses and raw routing data."""

import re
import subprocess
import sys
from pathlib import Path

import psutil

from netra.tools.contracts import Metrics


def interfaces() -> Metrics:
    """Sum cumulative counters for active, non-loopback interfaces, including virtual ones."""
    try:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True, nowrap=False)
        if not stats:
            raise OSError("No interface statistics available")
        count = active = sent = received = 0
        for name, state in stats.items():
            if re.fullmatch(r"lo[0-9]*", name) or "loopback" in state.flags.split(","):
                continue
            count += 1
            if not state.isup:
                continue
            # A disappearing interface should not fabricate a zero counter.
            io = counters[name]
            if io.bytes_sent < 0 or io.bytes_recv < 0:
                raise OSError("Negative interface counter")
            active += 1
            sent += io.bytes_sent
            received += io.bytes_recv
        return Metrics(
            interfaces_total=count, interfaces_up=active, bytes_sent=sent, bytes_received=received
        )
    except (psutil.Error, AttributeError, KeyError, TypeError, ValueError) as exc:
        raise OSError("Incomplete interface statistics") from exc


def _linux_default() -> bool:
    # Linux's main IPv4 forwarding table, with fixed-width hex destination, flags and mask.
    limit = 64 * 1024
    with Path("/proc/net/route").open("rb") as table:
        data = table.read(limit + 1)
    rows = data.splitlines()
    header = b"Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT".split()
    if len(data) > limit or not rows or rows[0].split() != header:
        raise OSError("Unsupported routing table")
    present = False
    for row in rows[1:]:
        fields = row.split()
        if (
            len(fields) != len(header)
            or not re.fullmatch(rb"[0-9a-fA-F]{4}", fields[3])
            or not all(re.fullmatch(rb"[0-9a-fA-F]{8}", fields[i]) for i in (1, 2, 7))
        ):
            raise OSError("Malformed routing table entry")
        flags = int(fields[3], 16)
        # RTF_UP and not RTF_REJECT. A direct route need not have a gateway.
        if (
            fields[1] == fields[7] == b"00000000"
            and fields[0] != b"*"
            and flags & 0x0001
            and not flags & 0x0200
        ):
            present = True
    return present


def _mac_default() -> bool:
    try:
        result = subprocess.run(
            ("/sbin/route", "-n", "get", "-inet", "default"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env={"LC_ALL": "C"},
            timeout=2,
            check=False,
            shell=False,
        )
    except subprocess.SubprocessError as exc:
        raise OSError("Route inspection failed") from exc
    if len(result.stdout) + len(result.stderr) > 8192:
        raise OSError("Oversized route response")
    # Darwin can report ESRCH on stderr and still return success for 'get'.
    if (
        not result.stdout
        and result.stderr.strip() == b"route: writing to routing socket: not in table"
    ):
        return False
    if result.returncode or result.stderr:
        raise OSError("Route inspection unavailable")
    fields = {}
    for line in result.stdout.splitlines():
        key, _, value = line.strip().partition(b":")
        if key in (b"destination", b"mask", b"flags"):
            fields[key] = value.strip()
    flags = re.fullmatch(rb"<([a-zA-Z0-9_,]+)>", fields.get(b"flags", b""))
    if not flags or fields.get(b"destination") not in {b"default", b"0.0.0.0"}:
        raise OSError("Malformed route response")
    labels = set(flags[1].split(b","))
    return (
        fields.get(b"mask", b"default") in {b"default", b"0.0.0.0"}
        and b"UP" in labels
        and labels.isdisjoint({b"REJECT", b"BLACKHOLE", b"HOST"})
    )


def route() -> Metrics:
    """Report an IPv4 default entry. This does not establish internet reachability."""
    if sys.platform == "darwin":
        return Metrics(default_route=_mac_default())
    if sys.platform == "linux":
        return Metrics(default_route=_linux_default())
    raise OSError("Unsupported platform for route inspection")
