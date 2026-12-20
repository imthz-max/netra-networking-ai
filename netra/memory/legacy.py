"""Legacy SQLite baseline store preserved verbatim for v2 tests and baseline CLI."""

import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID

from sqlalchemy import URL, Connection, create_engine

from netra.config import Contract
from netra.decision import Decision, decide
from netra.investigation import Observations, Report, Stage, Update
from netra.migrations import migrate


class Entry(Contract):
    id: UUID
    updated: datetime
    stage: Stage
    outcome: Literal["resolved", "unresolved"] | None


class Store:
    def __init__(self, directory: Path) -> None:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        db = directory / "history.sqlite3"
        self._engine = create_engine(URL.create("sqlite", database=str(db)), hide_parameters=True)
        with self._transaction() as conn:
            migrate(conn)
            cutoff = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
            # Longer than every allowed investigation. Another process may still
            # own a recent job, so do not invalidate fresh leases at startup.
            stale = (
                conn.exec_driver_sql(
                    """SELECT id FROM investigations WHERE updated < ?
                   AND stage NOT IN ('completed','failed','cancelled')""",
                    (cutoff,),
                )
                .scalars()
                .all()
            )
            for key in stale:
                self._append(conn, Update(investigation_id=UUID(key), stage=Stage.FAILED))

    @contextmanager
    def _transaction(self) -> Iterator[Connection]:
        with self._engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA foreign_keys = ON")
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            yield conn
            conn.commit()

    def close(self) -> None:
        self._engine.dispose()

    @staticmethod
    def _append(conn: Connection, update: Update) -> None:
        key = str(update.investigation_id)
        conn.exec_driver_sql(
            """INSERT INTO investigations(id,updated,stage) VALUES(?,?,?)
               ON CONFLICT(id) DO UPDATE SET updated=excluded.updated,stage=excluded.stage""",
            (key, update.timestamp.astimezone(UTC).isoformat(), update.stage.value),
        )
        conn.exec_driver_sql(
            "INSERT INTO updates(id,investigation_id,payload) VALUES(?,?,?)",
            (str(update.id), key, update.model_dump_json()),
        )

    def publish(self, update: Update) -> None:
        if update.stage != Stage.COMPLETED:
            with self._transaction() as conn:
                self._append(conn, update)

    def save(self, report: Report) -> None:
        data = report.observations
        if (
            not report.trace
            or report.trace[-1].stage != Stage.COMPLETED
            or any(event.investigation_id != data.investigation_id for event in report.trace)
        ):
            raise ValueError("Report must have a complete matching trace")
        if decide(data.route.intent, data.evidence, report.decision.facts) != report.decision:
            raise ValueError("Unsupported decision")
        key = str(data.investigation_id)
        content = " ".join(
            [
                data.route.intent.value,
                report.decision.summary,
                *(item.tool.value for item in data.evidence if item.status == "ok"),
                *(fact.observation for fact in report.decision.facts),
            ]
        )
        with self._transaction() as conn:
            self._append(conn, report.trace[-1])
            conn.exec_driver_sql(
                "INSERT INTO observations VALUES(?,?)", (key, data.model_dump_json())
            )
            conn.exec_driver_sql(
                "INSERT INTO decisions VALUES(?,?)", (key, report.decision.model_dump_json())
            )
            conn.exec_driver_sql("INSERT INTO history VALUES(?,?)", (key, content))

    def feedback(self, key: UUID, resolved: bool) -> None:
        with self._transaction() as conn:
            result = conn.exec_driver_sql(
                "UPDATE investigations SET outcome=? WHERE id=? AND stage='completed'",
                ("resolved" if resolved else "unresolved", str(key)),
            )
            if result.rowcount != 1:
                raise KeyError(key)

    def recent(self, query: str = "", limit: int = 30) -> list[Entry]:
        where = ""
        params: tuple[object, ...] = ()
        if query:
            words = re.findall(r"\w+", query[:200])[:10]
            if not words:
                return []
            where = "WHERE id IN (SELECT investigation_id FROM history WHERE history MATCH ?)"
            params = (" AND ".join(f'"{word}"' for word in words),)
        with self._engine.connect() as conn:
            rows = conn.exec_driver_sql(
                f"SELECT id, updated, stage, outcome FROM investigations {where} "
                "ORDER BY updated DESC LIMIT ?",
                (*params, max(1, min(limit, 100))),
            )
            return [
                Entry(
                    id=UUID(key),
                    updated=datetime.fromisoformat(updated),
                    stage=Stage(stage),
                    outcome=outcome,
                )
                for key, updated, stage, outcome in rows
            ]

    def get(self, key: UUID) -> Report:
        with self._engine.connect() as conn:
            row = conn.exec_driver_sql(
                """SELECT o.payload, d.payload FROM observations o
                   JOIN decisions d USING(investigation_id) WHERE o.investigation_id=?""",
                (str(key),),
            ).one_or_none()
            if row is None:
                raise KeyError(key)
            events = conn.exec_driver_sql(
                "SELECT payload FROM updates WHERE investigation_id=? ORDER BY rowid", (str(key),)
            ).scalars()
            data = Observations.model_validate_json(row[0])
            decision = Decision.model_validate_json(row[1])
            if (
                data.investigation_id != key
                or decide(data.route.intent, data.evidence, decision.facts) != decision
            ):
                raise ValueError("Inconsistent historical report")
            return Report(
                observations=data,
                decision=decision,
                trace=tuple(Update.model_validate_json(event) for event in events),
            )
