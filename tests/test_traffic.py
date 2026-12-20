from datetime import UTC, datetime, timedelta

import pytest

from netra.tools.contracts import Evidence, Metrics, Tool
from netra.traffic import rate, unexpected_route_loss

START = datetime(2026, 12, 14, tzinfo=UTC)


def snapshot(
    second: int, sent: int = 10, received: int = 20, up: int = 1, total: int = 2
) -> Evidence:
    return Evidence(
        timestamp=START + timedelta(seconds=second),
        tool=Tool.INTERFACES,
        status="ok",
        metrics=Metrics(
            bytes_sent=sent, bytes_received=received, interfaces_up=up, interfaces_total=total
        ),
        simulated=True,
    )


def route(second: int, present: bool) -> Evidence:
    return Evidence(
        timestamp=START + timedelta(seconds=second),
        tool=Tool.ROUTE,
        status="ok",
        metrics=Metrics(default_route=present),
        simulated=True,
    )


def test_rate_sums_both_directions() -> None:
    assert rate(snapshot(0), snapshot(2, sent=15, received=30)) == 60
    assert rate(snapshot(0), snapshot(2)) == 0


@pytest.mark.parametrize(
    "current",
    [
        snapshot(1, sent=9, received=100),
        snapshot(1, sent=100, received=19),
        snapshot(1, sent=10**350),
        snapshot(1, up=2),
        snapshot(1, total=3),
        snapshot(0),
        snapshot(-1),
        snapshot(1).model_copy(update={"simulated": False}),
        route(1, False),
        Evidence(tool=Tool.INTERFACES, status="timeout", simulated=True),
    ],
)
def test_incomparable_counters(current: Evidence) -> None:
    assert rate(snapshot(0), current) is None


def test_only_verified_route_disappearance_is_flagged() -> None:
    before, after = route(0, True), route(1, False)
    assert unexpected_route_loss(before, after)
    assert not unexpected_route_loss(route(0, False), after)
    assert not unexpected_route_loss(before, route(1, True))
    assert not unexpected_route_loss(before, route(-1, False))
    assert not unexpected_route_loss(before, after.model_copy(update={"simulated": False}))
    assert not unexpected_route_loss(snapshot(0), after)
    missing = Evidence(tool=Tool.ROUTE, status="unavailable", simulated=True)
    assert not unexpected_route_loss(before, missing)
