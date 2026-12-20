"""Base platform adapter protocol and bounded argument-only command execution."""

import shutil
import subprocess
from typing import Protocol

from pydantic import Field

from netra.config import Contract


class UtilityMissingError(OSError):
    """Raised cleanly when an optional OS networking binary is absent."""

    def __init__(self, binary: str) -> None:
        super().__init__(f"Required system utility is unavailable: {binary}")
        self.binary = binary


class RouteEntry(Contract):
    destination: str = Field(min_length=1, max_length=64)
    gateway: str | None = Field(default=None, max_length=64, repr=False)
    interface: str = Field(min_length=1, max_length=64, repr=False)
    flags: str = Field(default="", max_length=64)
    is_default: bool = False


class NeighborEntry(Contract):
    ip_address: str = Field(min_length=3, max_length=64, repr=False)
    mac_address: str | None = Field(default=None, max_length=32, repr=False)
    interface: str = Field(default="", max_length=64, repr=False)
    complete: bool = True


class DnsConfig(Contract):
    nameservers: tuple[str, ...] = Field(default=(), repr=False)
    search_domains: tuple[str, ...] = Field(default=(), repr=False)


class PingMetrics(Contract):
    target: str = Field(min_length=1, max_length=253, repr=False)
    transmitted: int = Field(ge=0)
    received: int = Field(ge=0)
    packet_loss_pct: float = Field(ge=0.0, le=100.0)
    min_ms: float | None = Field(default=None, ge=0.0)
    avg_ms: float | None = Field(default=None, ge=0.0)
    max_ms: float | None = Field(default=None, ge=0.0)
    jitter_ms: float | None = Field(default=None, ge=0.0)


class TracerouteHop(Contract):
    hop: int = Field(ge=1, le=64)
    address: str | None = Field(default=None, max_length=64, repr=False)
    rtt_ms: float | None = Field(default=None, ge=0.0)


def run_command(
    args: tuple[str, ...], *, timeout: int = 5, max_bytes: int = 65_536
) -> tuple[int, str, str]:
    """Execute one argument-based read-only command with shell=False and bounded output."""
    if not args or not args[0]:
        raise ValueError("Empty command")
    executable = args[0]
    if "/" in executable:
        resolved = executable if shutil.which(executable) else None
    else:
        resolved = shutil.which(executable)
    if resolved is None:
        raise UtilityMissingError(executable.rsplit("/", 1)[-1])
    try:
        completed = subprocess.run(
            (resolved, *args[1:]),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env={
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            },
            timeout=timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise UtilityMissingError(executable.rsplit("/", 1)[-1]) from exc
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"Command timed out: {executable.rsplit('/', 1)[-1]}") from exc
    except subprocess.SubprocessError as exc:
        raise OSError("Command execution failed") from exc

    if len(completed.stdout) + len(completed.stderr) > max_bytes:
        raise ValueError("Tool output exceeded byte bound")
    return (
        completed.returncode,
        completed.stdout.decode("utf-8", errors="replace"),
        completed.stderr.decode("utf-8", errors="replace"),
    )


class PlatformAdapter(Protocol):
    @property
    def os_name(self) -> str: ...

    def default_gateway(self) -> tuple[bool, str | None, str | None]: ...

    def routing_table(self) -> tuple[RouteEntry, ...]: ...

    def arp_table(self) -> tuple[NeighborEntry, ...]: ...

    def dns_config(self) -> DnsConfig: ...

    def ping_args(self, target: str, *, count: int = 3, timeout_s: int = 2) -> tuple[str, ...]: ...

    def parse_ping(self, target: str, stdout: str) -> PingMetrics: ...

    def traceroute_args(self, target: str, *, max_hops: int = 12) -> tuple[str, ...]: ...

    def parse_traceroute(self, stdout: str) -> tuple[TracerouteHop, ...]: ...
