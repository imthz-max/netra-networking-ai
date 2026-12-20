"""Authorized read-only connectivity probes: ping, traceroute, TCP connect, and HTTP."""

import asyncio
import re
import socket
from ipaddress import IPv4Address
from time import perf_counter

import httpx
from pydantic import Field, field_validator

from netra.config import Contract
from netra.tools.adapters import PingMetrics, TracerouteHop, get_platform_adapter, run_command

_HOST_PATTERN = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
_HTTP_URL = re.compile(r"^(https?)://([^/?#@\s:]+)(?::([1-9][0-9]{0,4}))?(/[^\s]*)?$")


def _validate_target(value: str) -> str:
    candidate = value.strip()
    try:
        return str(IPv4Address(candidate))
    except ValueError:
        if _HOST_PATTERN.fullmatch(candidate):
            return candidate.lower()
    raise ValueError("Expected an exact IPv4 address or ASCII hostname")


class PingInput(Contract):
    target: str = Field(min_length=3, max_length=253, repr=False)
    count: int = Field(default=3, ge=1, le=5)
    timeout_s: int = Field(default=2, ge=1, le=5)

    @field_validator("target")
    @classmethod
    def valid_target(cls, value: str) -> str:
        return _validate_target(value)


class PingOutput(Contract):
    metrics: PingMetrics


class TracerouteInput(Contract):
    target: str = Field(min_length=3, max_length=253, repr=False)
    max_hops: int = Field(default=12, ge=1, le=20)

    @field_validator("target")
    @classmethod
    def valid_target(cls, value: str) -> str:
        return _validate_target(value)


class TracerouteOutput(Contract):
    target: str = Field(repr=False)
    hops: tuple[TracerouteHop, ...]


class TcpTargetInput(Contract):
    host: str = Field(min_length=3, max_length=253, repr=False)
    port: int = Field(ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str) -> str:
        return str(IPv4Address(value.strip()))


class TcpOutput(Contract):
    host: str = Field(repr=False)
    port: int
    connected: bool
    latency_ms: float = Field(ge=0.0)


class HttpCheckInput(Contract):
    url: str = Field(min_length=8, max_length=512, repr=False)

    @field_validator("url")
    @classmethod
    def valid_http_url(cls, value: str) -> str:
        match = _HTTP_URL.fullmatch(value.strip())
        if match is None:
            raise ValueError("Expected an explicit HTTP(S) URL without userinfo")
        if match.group(3) is not None and not 1 <= int(match.group(3)) <= 65535:
            raise ValueError("Invalid URL port")
        return value.strip()

    @property
    def host(self) -> str:
        match = _HTTP_URL.fullmatch(self.url)
        assert match is not None
        return match.group(2).lower()


class HttpCheckOutput(Contract):
    url: str = Field(repr=False)
    status_code: int = Field(ge=100, le=599)
    latency_ms: float = Field(ge=0.0)
    reachable: bool


def ping_host(params: PingInput) -> PingOutput:
    adapter = get_platform_adapter()
    args = adapter.ping_args(params.target, count=params.count, timeout_s=params.timeout_s)
    total_timeout = max(3, params.count * params.timeout_s + 2)
    code, out, err = run_command(args, timeout=total_timeout, max_bytes=32_768)
    try:
        parsed = adapter.parse_ping(params.target, out)
    except ValueError as exc:
        if code != 0 and err:
            raise OSError(f"Ping failed: {err.strip()}") from exc
        raise
    return PingOutput(metrics=parsed)


def traceroute_host(params: TracerouteInput) -> TracerouteOutput:
    adapter = get_platform_adapter()
    args = adapter.traceroute_args(params.target, max_hops=params.max_hops)
    code, out, err = run_command(args, timeout=15, max_bytes=65_536)
    hops = adapter.parse_traceroute(out)
    if code != 0 and not hops:
        raise OSError(f"Traceroute failed: {err.strip() or 'unavailable'}")
    return TracerouteOutput(target=params.target, hops=hops)


async def tcp_connect(params: TcpTargetInput) -> TcpOutput:
    endpoint = (params.host, params.port)
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.setblocking(False)
        start = perf_counter()
        try:
            await loop.sock_connect(client, endpoint)
            connected = True
        except ConnectionRefusedError:
            connected = False
        return TcpOutput(
            host=params.host,
            port=params.port,
            connected=connected,
            latency_ms=(perf_counter() - start) * 1000,
        )


async def http_check(params: HttpCheckInput, *, timeout_s: int = 5) -> HttpCheckOutput:
    request = httpx.Request("HEAD", params.url)
    start = perf_counter()
    async with httpx.AsyncHTTPTransport(trust_env=False, retries=0) as transport:
        async with asyncio.timeout(timeout_s):
            response = await transport.handle_async_request(request)
            try:
                status = response.status_code
            finally:
                await response.aclose()
    return HttpCheckOutput(
        url=params.url,
        status_code=status,
        latency_ms=(perf_counter() - start) * 1000,
        reachable=200 <= status < 500,
    )
