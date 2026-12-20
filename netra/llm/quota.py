"""Persistent UTC-day reservations for local inference attempts, including failures."""

import asyncio
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path


def _day(now: datetime) -> str:
    if now.utcoffset() is None:
        raise ValueError("Quota timestamps must be timezone-aware")
    return now.astimezone(UTC).date().isoformat()


class Quota:
    def __init__(self, path: Path) -> None:
        self._path = path.absolute()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(self._path, timeout=2.0)) as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS inference_quota (
                       day TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK(calls > 0)
                   )"""
            )
            yield db

    async def reserve(self, now: datetime, limit: int) -> bool:
        if limit <= 0:
            return False
        return await asyncio.to_thread(self._reserve, _day(now), limit)

    def _reserve(self, day: str, limit: int) -> bool:
        # A single conditional write serializes reservations across CLI and server processes.
        with self._connection() as db:
            result = db.execute(
                """INSERT INTO inference_quota (day, calls) VALUES (?, 1)
                   ON CONFLICT(day) DO UPDATE SET calls = calls + 1 WHERE calls < ?""",
                (day, limit),
            )
            return result.rowcount == 1

    async def used(self, now: datetime) -> int:
        return await asyncio.to_thread(self._used, _day(now))

    def _used(self, day: str) -> int:
        with self._connection() as db:
            row = db.execute("SELECT calls FROM inference_quota WHERE day = ?", (day,)).fetchone()
            return 0 if row is None else int(row[0])
