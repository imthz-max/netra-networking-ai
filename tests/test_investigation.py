import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from netra.config import Settings
from netra.investigation import Investigation, Observations, Stage, Update
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.tools.contracts import Evidence, Tool


class Simulated:
    def __init__(self) -> None:
        self.ready = asyncio.Event()
        self.release = asyncio.Event()
        self.started: set[Tool] = set()

    async def execute(self, tool: Tool) -> Evidence:
        self.started.add(tool)
        if self.started == set(Tool):
            self.ready.set()
        await self.release.wait()
        return Evidence(tool=tool, status="unavailable", simulated=True)


async def test_parallel_one_shot(tmp_path: Path) -> None:
    tools = Simulated()
    events: list[Update] = []
    job = Investigation(
        Gateway(Settings(), data_dir=tmp_path), tools, simulated=True, publish=events.append
    )
    task = asyncio.create_task(job.collect("Why is my internet slow?"))
    await asyncio.wait_for(tools.ready.wait(), 2)
    with pytest.raises(RuntimeError):
        await job.collect("Run again")
    tools.release.set()
    result = await task
    assert result.route.intent == Intent.PERFORMANCE
    assert tuple(events) == job.trace
    assert events[-1].evidence_ids == tuple(e.id for e in result.evidence)
    assert Observations.model_validate_json(result.model_dump_json()) == result


async def test_cancel_and_no_model_monitoring(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tools = Simulated()
    gw = Gateway(Settings(), data_dir=tmp_path)
    monkeypatch.setattr(gw, "classify", AsyncMock(side_effect=AssertionError))
    job = Investigation(gw, tools, simulated=True)
    task = asyncio.create_task(job.collect(Intent.OVERVIEW))
    await asyncio.wait_for(tools.ready.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert job.trace[-1].stage == Stage.CANCELLED


async def test_mixed_observations_rejected(tmp_path: Path) -> None:
    tools = Simulated()
    tools.release.set()
    job = Investigation(Gateway(Settings(), data_dir=tmp_path), tools)
    with pytest.raises(ValueError, match="Simulated"):
        await job.collect(Intent.OVERVIEW)
    assert job.trace[-1].stage == Stage.FAILED
