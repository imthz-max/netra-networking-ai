"""Authorized socket statistics and optional read-only Scapy/SNMP/Netmiko/iPerf3 adapters."""

import importlib.util
import json
import shutil
from ipaddress import IPv4Address

import psutil
from pydantic import Field, field_validator

from netra.config import Contract
from netra.tools.adapters import UtilityMissingError, run_command


class SocketSummaryOutput(Contract):
    total_sockets: int = Field(ge=0)
    listening: int = Field(ge=0)
    established: int = Field(ge=0)
    tcp_count: int = Field(ge=0)
    udp_count: int = Field(ge=0)


class OptionalAdapterInput(Contract):
    target: str = Field(min_length=3, max_length=253, repr=False)
    port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("target")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(IPv4Address(value.strip()))


class OptionalAdapterOutput(Contract):
    adapter: str
    target: str = Field(repr=False)
    summary: dict[str, str | int | float | bool] = Field(default_factory=dict)


def inspect_sockets() -> SocketSummaryOutput:
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied as exc:
        raise PermissionError("Insufficient permission to inspect host sockets") from exc
    except psutil.Error as exc:
        raise OSError("Socket inspection unavailable") from exc
    listening = established = tcp_count = udp_count = 0
    for conn in conns:
        if conn.type.name == "SOCK_STREAM":
            tcp_count += 1
        elif conn.type.name == "SOCK_DGRAM":
            udp_count += 1
        if conn.status == "LISTEN":
            listening += 1
        elif conn.status == "ESTABLISHED":
            established += 1
    return SocketSummaryOutput(
        total_sockets=len(conns),
        listening=listening,
        established=established,
        tcp_count=tcp_count,
        udp_count=udp_count,
    )


def iperf3_bandwidth(params: OptionalAdapterInput) -> OptionalAdapterOutput:
    port = params.port or 5201
    code, out, err = run_command(
        ("iperf3", "-c", params.target, "-p", str(port), "-J", "-t", "3"),
        timeout=10,
        max_bytes=65_536,
    )
    if code != 0:
        raise OSError(f"iperf3 failed: {err.strip() or 'unavailable'}")
    payload = json.loads(out)
    end = payload.get("end") if isinstance(payload, dict) else {}
    sum_sent = end.get("sum_sent") if isinstance(end, dict) else {}
    bps = float(sum_sent.get("bits_per_second") or 0.0) if isinstance(sum_sent, dict) else 0.0
    return OptionalAdapterOutput(
        adapter="iperf3",
        target=params.target,
        summary={"bits_per_second": bps, "port": port},
    )


def check_scapy_summary(params: OptionalAdapterInput) -> OptionalAdapterOutput:
    if importlib.util.find_spec("scapy") is None:
        raise UtilityMissingError("scapy")
    return OptionalAdapterOutput(
        adapter="scapy",
        target=params.target,
        summary={"available": True, "mode": "read_only"},
    )


def check_snmp_readonly(params: OptionalAdapterInput) -> OptionalAdapterOutput:
    binary = shutil.which("snmpget")
    if binary is None and importlib.util.find_spec("pysnmp") is None:
        raise UtilityMissingError("snmpget/pysnmp")
    if binary is not None:
        code, out, err = run_command(
            (binary, "-v2c", "-c", "public", params.target, "1.3.6.1.2.1.1.3.0"),
            timeout=5,
            max_bytes=8192,
        )
        if code != 0:
            raise OSError(f"SNMP query failed: {err.strip() or 'unavailable'}")
        return OptionalAdapterOutput(
            adapter="snmp",
            target=params.target,
            summary={"sysUpTime": out.strip()[:128]},
        )
    return OptionalAdapterOutput(adapter="snmp", target=params.target, summary={"available": True})


def check_netmiko_readonly(params: OptionalAdapterInput) -> OptionalAdapterOutput:
    if importlib.util.find_spec("netmiko") is None:
        raise UtilityMissingError("netmiko")
    return OptionalAdapterOutput(
        adapter="netmiko",
        target=params.target,
        summary={"available": True, "mode": "read_only"},
    )
