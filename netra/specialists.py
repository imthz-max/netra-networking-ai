"""Read-only interpretations. Only successful measurements become facts."""

from collections.abc import Iterator
from enum import StrEnum, auto
from uuid import UUID

from netra.config import Contract
from netra.tools.contracts import Evidence, Metrics, Tool


class Finding(StrEnum):
    NO_INTERFACES = auto()
    INTERFACE_UP = auto()
    DEFAULT_ROUTE = auto()
    NO_DEFAULT_ROUTE = auto()
    RESOLVED = auto()
    NO_ANSWER = auto()
    CONNECTED = auto()
    REFUSED = auto()
    SLOW_CONNECT = auto()
    SLOW_LOOKUP = auto()
    COUNTERS = auto()


class Fact(Contract):
    evidence_id: UUID
    finding: Finding
    observation: str


def discovery(m: Metrics) -> Iterator[tuple[Finding, str]]:
    if m.interfaces_up is not None:
        yield (
            Finding.INTERFACE_UP if m.interfaces_up else Finding.NO_INTERFACES,
            f"{m.interfaces_up} of {m.interfaces_total} non-loopback interfaces are up.",
        )
    if m.default_route is not None:
        yield (
            (Finding.DEFAULT_ROUTE, "IPv4 default route present.")
            if m.default_route
            else (Finding.NO_DEFAULT_ROUTE, "No usable IPv4 default route observed.")
        )


def connectivity(m: Metrics) -> Iterator[tuple[Finding, str]]:
    if m.connected is True:
        yield Finding.CONNECTED, f"TCP connection succeeded in {m.latency_ms:.1f} ms."
    if m.connected is False:
        yield Finding.REFUSED, "The configured TCP connection was refused."


def dns(m: Metrics) -> Iterator[tuple[Finding, str]]:
    if m.resolved is True:
        yield Finding.RESOLVED, f"The configured name resolved in {m.dns_ms:.1f} ms."
    if m.resolved is False:
        yield Finding.NO_ANSWER, "The system resolver returned no address for the configured name."


def performance(m: Metrics) -> Iterator[tuple[Finding, str]]:
    if m.connected and m.latency_ms is not None and m.latency_ms >= 250:
        yield Finding.SLOW_CONNECT, "TCP connection time reached the 250 ms review threshold."
    if m.resolved and m.dns_ms is not None and m.dns_ms >= 500:
        yield Finding.SLOW_LOOKUP, "Name lookup time reached the 500 ms review threshold."


def traffic(m: Metrics) -> Iterator[tuple[Finding, str]]:
    if m.bytes_received is not None and m.bytes_sent is not None:
        yield (
            Finding.COUNTERS,
            (
                f"Active interface totals are {m.bytes_received} bytes received and "
                f"{m.bytes_sent} bytes sent."
            ),
        )


_SPECIALISTS = {
    Tool.INTERFACES: (discovery, traffic),
    Tool.ROUTE: (discovery,),
    Tool.DNS: (dns, performance),
    Tool.TCP: (connectivity, performance),
}


def analyze(evidence: tuple[Evidence, ...]) -> tuple[Fact, ...]:
    return tuple(
        Fact(evidence_id=record.id, finding=finding, observation=text)
        for record in evidence
        if record.status == "ok" and record.metrics is not None
        for specialist in _SPECIALISTS[record.tool]
        for finding, text in specialist(record.metrics)
    )
