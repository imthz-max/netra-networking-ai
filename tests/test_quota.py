import asyncio
import multiprocessing
import sqlite3
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from netra.llm.quota import Quota

NOW = datetime(2026, 12, 14, 23, 59, 59, tzinfo=UTC)


async def test_lazy_and_disabled(tmp_path: Path) -> None:
    path = tmp_path / "state" / "quota.db"
    ledger = Quota(path)
    assert not await ledger.reserve(NOW, 0)
    assert not await ledger.reserve(NOW, -1)
    assert not path.parent.exists()
    assert await ledger.used(NOW) == 0
    assert path.is_file()


async def test_restart_and_utc_rollover(tmp_path: Path) -> None:
    path = tmp_path / "quota.db"
    assert await Quota(path).reserve(NOW, 1)
    restarted = Quota(path)
    local_time = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert not await restarted.reserve(local_time, 1)
    tomorrow = local_time + timedelta(seconds=1)
    assert await restarted.used(tomorrow) == 0
    assert await restarted.reserve(tomorrow, 1)
    assert await restarted.used(NOW) == 1
    assert await restarted.used(tomorrow) == 1


async def test_concurrent_reservations(tmp_path: Path) -> None:
    path = tmp_path / "quota.db"
    outcomes = await asyncio.gather(*(Quota(path).reserve(NOW, 4) for _ in range(24)))
    assert sum(outcomes) == await Quota(path).used(NOW) == 4


def _reserve_in_process(path: Path) -> bool:
    return asyncio.run(Quota(path).reserve(NOW, 2))


def test_multiple_processes(tmp_path: Path) -> None:
    path = tmp_path / "quota.db"
    with ProcessPoolExecutor(
        max_workers=3, mp_context=multiprocessing.get_context("spawn")
    ) as pool:
        assert sum(pool.map(_reserve_in_process, [path] * 9)) == 2
    assert asyncio.run(Quota(path).used(NOW)) == 2


async def test_storage_errors_propagate(tmp_path: Path) -> None:
    path = tmp_path / "quota.db"
    path.write_bytes(b"broken database")
    ledger = Quota(path)
    with pytest.raises(sqlite3.Error):
        await ledger.reserve(NOW, 1)
    with pytest.raises(sqlite3.Error):
        await ledger.used(NOW)


async def test_unknown_timezone_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        await Quota(tmp_path / "quota.db").reserve(NOW.replace(tzinfo=None), 1)
