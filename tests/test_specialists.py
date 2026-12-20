import pytest

from netra.specialists import Finding, analyze
from netra.tools.contracts import Evidence, Metrics, Tool


@pytest.mark.parametrize(
    ("tool", "metrics", "expected"),
    [
        (Tool.ROUTE, Metrics(default_route=False), [Finding.NO_DEFAULT_ROUTE]),
        (
            Tool.INTERFACES,
            Metrics(interfaces_up=0, interfaces_total=2, bytes_sent=0, bytes_received=0),
            [Finding.NO_INTERFACES, Finding.COUNTERS],
        ),
        (Tool.TCP, Metrics(connected=False, latency_ms=300), [Finding.REFUSED]),
        (
            Tool.TCP,
            Metrics(connected=True, latency_ms=250),
            [Finding.CONNECTED, Finding.SLOW_CONNECT],
        ),
        (Tool.DNS, Metrics(resolved=False, dns_ms=600), [Finding.NO_ANSWER]),
        (Tool.DNS, Metrics(resolved=True, dns_ms=499), [Finding.RESOLVED]),
        (Tool.DNS, Metrics(resolved=True, dns_ms=500), [Finding.RESOLVED, Finding.SLOW_LOOKUP]),
    ],
)
def test_specialists(tool: Tool, metrics: Metrics, expected: list[Finding]) -> None:
    data = Evidence(tool=tool, metrics=metrics, simulated=True, status="ok")
    facts = analyze((data,))
    assert [f.finding for f in facts] == expected
    assert all(f.evidence_id == data.id for f in facts)


def test_no_measurement_no_claim() -> None:
    assert not analyze(tuple(Evidence(tool=tool, status="timeout") for tool in Tool))
