"""Compare consecutive passive observations. Never mix real and simulated data."""

from datetime import UTC
from math import isfinite

from netra.tools.contracts import Evidence, Metrics, Tool


def _pair(
    previous: Evidence, current: Evidence, tool: Tool
) -> tuple[Metrics, Metrics, float] | None:
    if (
        previous.tool != tool
        or current.tool != tool
        or previous.status != "ok"
        or current.status != "ok"
        or previous.simulated != current.simulated
        or previous.metrics is None
        or current.metrics is None
    ):
        return None
    elapsed = current.timestamp.astimezone(UTC) - previous.timestamp.astimezone(UTC)
    if elapsed.total_seconds() <= 0:
        return None
    return previous.metrics, current.metrics, elapsed.total_seconds()


def rate(previous: Evidence, current: Evidence) -> float | None:
    """Aggregate transmit plus receive throughput in bits/s, excluding counter resets."""
    pair = _pair(previous, current, Tool.INTERFACES)
    if pair is None:
        return None
    before, after, seconds = pair
    if (
        before.interfaces_up != after.interfaces_up
        or before.interfaces_total != after.interfaces_total
        or before.bytes_sent is None
        or before.bytes_received is None
        or after.bytes_sent is None
        or after.bytes_received is None
    ):
        return None
    sent = after.bytes_sent - before.bytes_sent
    received = after.bytes_received - before.bytes_received
    if sent < 0 or received < 0:
        return None
    try:
        bits_per_second = 8 * (sent + received) / seconds
    except OverflowError:
        return None
    return bits_per_second if isfinite(bits_per_second) else None


def unexpected_route_loss(previous: Evidence, current: Evidence) -> bool:
    """Flag disappearance of a default route without assigning a cause."""
    pair = _pair(previous, current, Tool.ROUTE)
    return pair is not None and pair[0].default_route is True and pair[1].default_route is False
