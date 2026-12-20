from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from netra.config import Settings
from netra.llm.contracts import Intent
from netra.monitor import Monitor, monitor
from netra.service import Service
from netra.tools.contracts import Evidence, Metrics, Tool


class Readings:
    tick = 0

    async def execute(self, tool: Tool) -> Evidence:
        metrics: Metrics | None = None
        if tool == Tool.INTERFACES:
            metrics = Metrics(
                interfaces_up=1,
                interfaces_total=1,
                bytes_sent=0,
                bytes_received=self.tick * 1000 + (10**8 if self.tick >= 7 else 0),
            )
        if tool == Tool.ROUTE:
            metrics = Metrics(default_route=self.tick < 7)
        return Evidence(
            timestamp=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=self.tick),
            tool=tool,
            status="ok" if metrics else "denied",
            metrics=metrics,
            simulated=True,
        )


async def test_monitor_deduplicates_and_separates_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = Service(Settings(), tmp_path)
    monkeypatch.setattr(svc.gateway, "classify", AsyncMock(side_effect=AssertionError))
    source = Readings()
    detector = Monitor()
    samples = []
    for i in range(9):
        source.tick = i
        report = await svc.investigate(Intent.OVERVIEW, simulation=source)
        samples.append(detector.observe(report))
    assert samples[0].bits_per_second is None
    assert samples[1].bits_per_second == 8000
    assert samples[7].baseline_bps == 8000
    assert any("traffic" in issue for issue in samples[7].new_alerts)
    assert any("disappeared" in issue for issue in samples[7].new_alerts)
    assert not samples[8].new_alerts
    with pytest.raises(ValueError):
        detector.observe(await svc.investigate(Intent.UNKNOWN))
    assert len(svc.store.recent()) == 10
    svc.close()


async def test_loop_first_observation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    svc = Service(Settings(), tmp_path)
    report = await svc.investigate(Intent.OVERVIEW, simulation=Readings())
    run = AsyncMock(return_value=report)
    monkeypatch.setattr(svc, "investigate", run)
    stream = monitor(svc)
    assert (await anext(stream)).simulated
    await stream.aclose()
    run.assert_awaited_once_with(Intent.OVERVIEW)
    svc.close()
