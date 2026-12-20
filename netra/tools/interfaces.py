"""Detailed read-only local network interface inspection via psutil."""

import re

import psutil

from netra.config import Contract
from netra.schemas.network import InterfaceRecord


class EmptyInput(Contract):
    """Explicit empty parameter schema for parameterless passive tools."""


class InterfaceDetailOutput(Contract):
    interfaces_up: int
    interfaces_total: int
    bytes_sent: int
    bytes_received: int
    errors_in: int
    errors_out: int
    drops_in: int
    drops_out: int
    interfaces: tuple[InterfaceRecord, ...]


def read_interfaces_detail() -> InterfaceDetailOutput:
    """Collect non-loopback interface stats, counters, errors, and drops."""
    try:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True, nowrap=False)
        if not stats:
            raise OSError("No interface statistics available")
        records: list[InterfaceRecord] = []
        up_count = total = sent = received = errin = errout = dropin = dropout = 0
        for name, state in stats.items():
            if re.fullmatch(r"lo[0-9]*", name) or "loopback" in state.flags.split(","):
                continue
            total += 1
            if not state.isup:
                records.append(
                    InterfaceRecord(
                        name=name,
                        is_up=False,
                        speed_mbps=state.speed if state.speed > 0 else None,
                        mtu=state.mtu if state.mtu >= 68 else None,
                        bytes_sent=0,
                        bytes_received=0,
                    )
                )
                continue
            io = counters[name]
            if io.bytes_sent < 0 or io.bytes_recv < 0:
                raise OSError("Negative interface counter")
            up_count += 1
            sent += io.bytes_sent
            received += io.bytes_recv
            errin += max(0, io.errin)
            errout += max(0, io.errout)
            dropin += max(0, io.dropin)
            dropout += max(0, io.dropout)
            records.append(
                InterfaceRecord(
                    name=name,
                    is_up=True,
                    speed_mbps=state.speed if state.speed > 0 else None,
                    mtu=state.mtu if state.mtu >= 68 else None,
                    bytes_sent=io.bytes_sent,
                    bytes_received=io.bytes_recv,
                    errors_in=max(0, io.errin),
                    errors_out=max(0, io.errout),
                    drops_in=max(0, io.dropin),
                    drops_out=max(0, io.dropout),
                )
            )
        return InterfaceDetailOutput(
            interfaces_up=up_count,
            interfaces_total=total,
            bytes_sent=sent,
            bytes_received=received,
            errors_in=errin,
            errors_out=errout,
            drops_in=dropin,
            drops_out=dropout,
            interfaces=tuple(records),
        )
    except (psutil.Error, AttributeError, KeyError, TypeError, ValueError) as exc:
        raise OSError("Incomplete interface statistics") from exc
