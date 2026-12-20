"""Per-provider UTC-day SQLite quota tracking alongside investigation token budgets."""

import asyncio
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path


def _utc_day(now: datetime) -> str:
    if now.utcoffset() is None:
        raise ValueError("Quota timestamps must be timezone-aware")
    return now.astimezone(UTC).date().isoformat()


class QuotaManager:
    """Atomic per-provider UTC-day call and token accounting."""

    def __init__(self, path: Path) -> None:
        self._path = path.absolute()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(self._path, timeout=2.0)) as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS provider_quota (
                       provider TEXT NOT NULL,
                       day TEXT NOT NULL,
                       calls INTEGER NOT NULL CHECK(calls >= 0),
                       tokens INTEGER NOT NULL CHECK(tokens >= 0),
                       PRIMARY KEY (provider, day)
                   )"""
            )
            yield db

    async def reserve(self, provider: str, now: datetime, limit: int) -> bool:
        if limit <= 0:
            return False
        return await asyncio.to_thread(self._reserve, provider, _utc_day(now), limit)

    def _reserve(self, provider: str, day: str, limit: int) -> bool:
        with self._connection() as db:
            result = db.execute(
                """INSERT INTO provider_quota (provider, day, calls, tokens)
                   VALUES (?, ?, 1, 0)
                   ON CONFLICT(provider, day) DO UPDATE
                   SET calls = calls + 1 WHERE calls < ?""",
                (provider, day, limit),
            )
            return result.rowcount == 1

    async def record_tokens(self, provider: str, now: datetime, tokens: int) -> None:
        if tokens <= 0:
            return
        await asyncio.to_thread(self._record_tokens, provider, _utc_day(now), tokens)

    def _record_tokens(self, provider: str, day: str, tokens: int) -> None:
        with self._connection() as db:
            db.execute(
                """INSERT INTO provider_quota (provider, day, calls, tokens)
                   VALUES (?, ?, 0, ?)
                   ON CONFLICT(provider, day) DO UPDATE
                   SET tokens = tokens + excluded.tokens""",
                (provider, day, tokens),
            )

    async def used(self, provider: str, now: datetime) -> tuple[int, int]:
        return await asyncio.to_thread(self._used, provider, _utc_day(now))

    def _used(self, provider: str, day: str) -> tuple[int, int]:
        with self._connection() as db:
            row = db.execute(
                "SELECT calls, tokens FROM provider_quota WHERE provider = ? AND day = ?",
                (provider, day),
            ).fetchone()
            return (0, 0) if row is None else (int(row[0]), int(row[1]))
