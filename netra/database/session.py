"""Database engine and session lifecycle management (SQLite local default + PostgreSQL)."""

import asyncio
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import URL, Connection, Engine, create_engine, event, make_url
from sqlalchemy.orm import Session, sessionmaker


def ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes returned by SQLite back into timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def build_database_url(target: str | Path) -> URL:
    """Normalize a local SQLite directory/file path or full SQLAlchemy URL safely."""
    if isinstance(target, Path):
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        db_file = target / "netra.sqlite3"
        return URL.create("sqlite", database=str(db_file))
    if "://" in target:
        return make_url(target)
    path = Path(target)
    if path.suffix in {".sqlite3", ".db"}:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return URL.create("sqlite", database=str(path))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return URL.create("sqlite", database=str(path / "netra.sqlite3"))


def create_db_engine(target: str | Path) -> Engine:
    """Create a hardened SQLAlchemy engine with hidden bound parameters and SQLite FK safety."""
    url = build_database_url(target)
    engine = create_engine(url, hide_parameters=True, future=True)

    if url.drivername.startswith("sqlite"):
        is_memory = not url.database or url.database == ":memory:"

        @event.listens_for(engine, "connect")
        def _on_sqlite_connect(dbapi_connection: Any, _connection_record: Any) -> None:
            dbapi_connection.isolation_level = None
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA busy_timeout = 5000")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode = WAL")
            cursor.close()

        @event.listens_for(engine, "begin")
        def _on_sqlite_begin(conn: Connection) -> None:
            opts = conn.get_execution_options()
            mode = "BEGIN IMMEDIATE" if opts.get("sqlite_immediate") else "BEGIN"
            conn.exec_driver_sql(mode)

    return engine


class Database:
    """Central synchronous session manager with safe explicit transactions and async bridging."""

    def __init__(self, target: str | Path, *, run_migrations: bool = True) -> None:
        self.url = build_database_url(target)
        self.engine = create_db_engine(target)
        self._session_factory = sessionmaker(
            bind=self.engine,
            expire_on_commit=False,
            autoflush=False,
        )
        if run_migrations:
            from netra.database.migrations import upgrade_database

            upgrade_database(self.engine)

    @property
    def is_sqlite(self) -> bool:
        return self.engine.dialect.name == "sqlite"

    @contextmanager
    def session(self, *, write: bool = False) -> Iterator[Session]:
        """Yield an explicit SQLAlchemy session; SQLite writes use BEGIN IMMEDIATE."""
        with self._session_factory() as sess:
            try:
                if write and self.is_sqlite:
                    sess.connection(execution_options={"sqlite_immediate": True})
                yield sess
                if write:
                    sess.commit()
            except Exception:
                sess.rollback()
                raise

    async def run_in_thread[T](self, fn: Callable[[], T]) -> T:
        """Execute synchronous DB work off the asyncio event loop."""
        return await asyncio.to_thread(fn)

    def close(self) -> None:
        self.engine.dispose()
