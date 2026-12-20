from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from netra.config import Settings
from netra.investigation import Investigation, Stage, Update
from netra.llm.gateway import Gateway
from netra.memory import Store
from netra.tools.contracts import Evidence, Metrics, Tool


class Snapshot:
    async def execute(self, tool: Tool) -> Evidence:
        if tool == Tool.DNS:
            return Evidence(
                tool=tool, status="ok", metrics=Metrics(resolved=False, dns_ms=2), simulated=True
            )
        return Evidence(tool=tool, status="denied", simulated=True)


async def test_history(tmp_path: Path) -> None:
    store = Store(tmp_path)
    job = Investigation(
        Gateway(Settings(), data_dir=tmp_path), Snapshot(), simulated=True, publish=store.publish
    )
    report = await job.run("DNS privateprompt")
    store.save(report)
    store.close()
    store = Store(tmp_path)
    assert store.get(job.id) == report
    assert [entry.id for entry in store.recent("DNS")] == [job.id]
    assert not store.recent("privateprompt")
    assert not store.recent("'* + \")")
    store.feedback(job.id, resolved=True)
    assert store.recent()[0].outcome == "resolved"
    assert store.get(job.id) == report
    with pytest.raises(KeyError):
        store.feedback(uuid4(), resolved=True)
    with pytest.raises(KeyError):
        store.get(uuid4())
    store.close()


def test_recovery_does_not_repeat_probes(tmp_path: Path) -> None:
    stale = Update(
        investigation_id=uuid4(),
        stage=Stage.EXECUTING,
        timestamp=datetime.now(UTC) - timedelta(minutes=6),
    )
    active = Update(investigation_id=uuid4(), stage=Stage.PLANNING)
    store = Store(tmp_path)
    store.publish(stale)
    store.publish(active)
    store.close()
    store = Store(tmp_path)
    assert {item.id: item.stage for item in store.recent()} == {
        stale.investigation_id: Stage.FAILED,
        active.investigation_id: Stage.PLANNING,
    }
    store.close()


async def test_persist_service_without_raw_objective(tmp_path: Path) -> None:
    from netra.service import Service

    app = Service(Settings(), tmp_path)
    report = await app.investigate("DNS secret-question", simulation=Snapshot())
    assert app.store.get(report.observations.investigation_id) == report
    assert "secret-question" not in report.model_dump_json()
    app.close()
