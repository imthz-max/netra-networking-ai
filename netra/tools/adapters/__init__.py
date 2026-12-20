"""Platform-specific read-only networking adapters for macOS and Linux."""

import sys

from netra.tools.adapters.base import (
    DnsConfig,
    NeighborEntry,
    PingMetrics,
    PlatformAdapter,
    RouteEntry,
    TracerouteHop,
    UtilityMissingError,
    run_command,
)
from netra.tools.adapters.linux import LinuxAdapter
from netra.tools.adapters.macos import MacOSAdapter


def get_platform_adapter(platform: str | None = None) -> PlatformAdapter:
    target = sys.platform if platform is None else platform
    if target == "darwin":
        return MacOSAdapter()
    if target == "linux":
        return LinuxAdapter()
    raise OSError(f"Unsupported operating system: {target}")


__all__ = [
    "DnsConfig",
    "LinuxAdapter",
    "MacOSAdapter",
    "NeighborEntry",
    "PingMetrics",
    "PlatformAdapter",
    "RouteEntry",
    "TracerouteHop",
    "UtilityMissingError",
    "get_platform_adapter",
    "run_command",
]
