"""Authorized DNS resolution and multi-resolver consistency comparison."""

import asyncio
import os
import re
import socket
import struct
from ipaddress import IPv4Address
from time import perf_counter

from pydantic import Field, field_validator

from netra.config import Contract
from netra.tools.adapters import get_platform_adapter

_ASCII_HOST = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def _valid_hostname(value: str) -> str:
    cleaned = value.strip().lower()
    if not _ASCII_HOST.fullmatch(cleaned):
        raise ValueError("Expected an exact ASCII hostname")
    return cleaned


class DnsLookupInput(Contract):
    hostname: str = Field(min_length=3, max_length=253, repr=False)

    @field_validator("hostname")
    @classmethod
    def check_host(cls, value: str) -> str:
        return _valid_hostname(value)


class DnsLookupOutput(Contract):
    hostname: str = Field(repr=False)
    resolved: bool
    dns_ms: float = Field(ge=0.0)
    addresses: tuple[str, ...] = Field(default=(), repr=False)


class DnsCompareInput(Contract):
    hostname: str = Field(min_length=3, max_length=253, repr=False)
    resolvers: tuple[str, ...] = Field(min_length=1, max_length=4, repr=False)

    @field_validator("hostname")
    @classmethod
    def check_host(cls, value: str) -> str:
        return _valid_hostname(value)

    @field_validator("resolvers", mode="before")
    @classmethod
    def to_tuple(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("resolvers")
    @classmethod
    def valid_ips(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(str(IPv4Address(ip.strip())) for ip in value)


class ResolverAnswer(Contract):
    resolver: str = Field(repr=False)
    resolved: bool
    dns_ms: float = Field(ge=0.0)
    addresses: tuple[str, ...] = Field(default=(), repr=False)
    error: str | None = None


class DnsCompareOutput(Contract):
    hostname: str = Field(repr=False)
    answers: tuple[ResolverAnswer, ...]
    consistent: bool
    system_nameservers: tuple[str, ...] = Field(default=(), repr=False)


def _encode_dns_query(hostname: str, txid: int) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in hostname.rstrip(".").split(".")
    )
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    seen = 0
    pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            return pos + 1
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            return pos + 2
        seen += 1
        if seen > 64:
            raise ValueError("Malformed DNS name")
        pos += 1 + length
    raise ValueError("Truncated DNS name")


def _decode_a_records(packet: bytes, expected_txid: int) -> tuple[bool, tuple[str, ...]]:
    if len(packet) < 12:
        raise ValueError("Truncated DNS packet")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise ValueError("Mismatched DNS transaction ID")
    rcode = flags & 0x000F
    if rcode == 3:
        return False, ()
    if rcode != 0:
        raise OSError(f"Resolver error code {rcode}")
    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(packet, pos) + 4
    addresses: list[str] = []
    for _ in range(ancount):
        if pos >= len(packet):
            break
        pos = _skip_dns_name(packet, pos)
        if pos + 10 > len(packet):
            raise ValueError("Truncated DNS answer")
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        rdata = packet[pos : pos + rdlength]
        if len(rdata) != rdlength:
            raise ValueError("Truncated DNS rdata")
        pos += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            addresses.append(str(IPv4Address(rdata)))
    return bool(addresses), tuple(sorted(set(addresses)))


def _query_single_resolver(
    hostname: str, resolver_ip: str, timeout_s: float = 2.0
) -> ResolverAnswer:
    txid = int.from_bytes(os.urandom(2), "big")
    packet = _encode_dns_query(hostname, txid)
    start = perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout_s)
            sock.sendto(packet, (resolver_ip, 53))
            reply, _ = sock.recvfrom(4096)
        resolved, addrs = _decode_a_records(reply, txid)
        return ResolverAnswer(
            resolver=resolver_ip,
            resolved=resolved,
            dns_ms=(perf_counter() - start) * 1000,
            addresses=addrs,
        )
    except (TimeoutError, OSError, ValueError) as exc:
        return ResolverAnswer(
            resolver=resolver_ip,
            resolved=False,
            dns_ms=(perf_counter() - start) * 1000,
            error=type(exc).__name__,
        )


async def lookup_dns(params: DnsLookupInput) -> DnsLookupOutput:
    loop = asyncio.get_running_loop()
    start = perf_counter()
    try:
        answers = await loop.getaddrinfo(params.hostname + ".", None, type=socket.SOCK_STREAM)
        addrs = tuple(sorted({str(row[4][0]) for row in answers if row[4]}))
        resolved = bool(addrs)
    except socket.gaierror as error:
        if error.errno not in {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}:
            raise
        addrs = ()
        resolved = False
    return DnsLookupOutput(
        hostname=params.hostname,
        resolved=resolved,
        dns_ms=(perf_counter() - start) * 1000,
        addresses=addrs,
    )


async def compare_resolvers(params: DnsCompareInput) -> DnsCompareOutput:
    try:
        sys_ns = get_platform_adapter().dns_config().nameservers
    except OSError:
        sys_ns = ()
    results = await asyncio.gather(
        *(asyncio.to_thread(_query_single_resolver, params.hostname, ip) for ip in params.resolvers)
    )
    ok_sets = [frozenset(ans.addresses) for ans in results if ans.error is None]
    consistent = len(set(ok_sets)) <= 1 and all(ans.error is None for ans in results)
    return DnsCompareOutput(
        hostname=params.hostname,
        answers=tuple(results),
        consistent=consistent,
        system_nameservers=sys_ns,
    )
