"""Injection-safe SQLite FTS5 memory retrieval with portable PostgreSQL fallback."""

import re
from typing import Literal

from sqlalchemy import select

from netra.config import Contract
from netra.database.models import (
    DecisionRow,
    ProceduralWorkflowRow,
    ResolutionOutcomeRow,
    SemanticMemoryRow,
)
from netra.database.session import Database
from netra.policies.redaction import redact_text

type MemoryCategory = Literal[
    "working", "episodic", "semantic", "procedural", "model_perf", "baseline"
]


class MemoryHit(Contract):
    """Typed cross-category search match distinguishing verified vs unverified history."""

    category: str
    item_id: str
    title: str
    snippet: str
    verified: bool


def sanitize_fts_query(query: str) -> str | None:
    """Convert arbitrary user text into bounded, quoted FTS5 terms to prevent FTS5 injection."""
    words = re.findall(r"\w+", query[:200])[:10]
    if not words:
        return None
    return " AND ".join(f'"{word}"' for word in words)


class MemoryRetriever:
    """Unified full-text memory search across episodic, semantic, and procedural stores."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def upsert_fts_entry(
        self,
        *,
        category: str,
        item_id: str,
        title: str,
        content: str,
        verified: bool,
    ) -> None:
        if not self._db.is_sqlite:
            return
        safe_title = redact_text(title, redact_network=False)[:200]
        safe_content = redact_text(content, redact_network=False)[:4096]
        with self._db.session(write=True) as sess:
            conn = sess.connection()
            conn.exec_driver_sql(
                "DELETE FROM memory_fts WHERE category = ? AND item_id = ?",
                (category, item_id),
            )
            conn.exec_driver_sql(
                "INSERT INTO memory_fts(category, item_id, title, content, verified) "
                "VALUES(?, ?, ?, ?, ?)",
                (category, item_id, safe_title, safe_content, "1" if verified else "0"),
            )

    def search(
        self,
        query: str,
        *,
        category: str | None = None,
        verified_only: bool = False,
        limit: int = 20,
    ) -> tuple[MemoryHit, ...]:
        bounded = max(1, min(limit, 100))
        fts_expr = sanitize_fts_query(query)
        if fts_expr is None:
            return ()

        if self._db.is_sqlite:
            clauses = ["memory_fts MATCH ?"]
            params: list[object] = [fts_expr]
            if category is not None:
                clauses.append("category = ?")
                params.append(category)
            if verified_only:
                clauses.append("verified = '1'")
            params.append(bounded)
            where_sql = " AND ".join(clauses)
            with self._db.session() as sess:
                rows = (
                    sess.connection()
                    .exec_driver_sql(
                        f"SELECT category, item_id, title, content, verified "
                        f"FROM memory_fts WHERE {where_sql} LIMIT ?",
                        tuple(params),
                    )
                    .all()
                )
            return tuple(
                MemoryHit(
                    category=str(row[0]),
                    item_id=str(row[1]),
                    title=str(row[2]),
                    snippet=str(row[3])[:240],
                    verified=(str(row[4]) == "1"),
                )
                for row in rows
            )

        # Portable PostgreSQL fallback across ORM tables without FTS5 virtual tables.
        tokens = [w.lower() for w in re.findall(r"\w+", query[:200])[:10]]
        hits: list[MemoryHit] = []
        with self._db.session() as sess:
            if category in {None, "episodic"}:
                dec_rows = sess.scalars(
                    select(DecisionRow).order_by(DecisionRow.created_at.desc()).limit(200)
                ).all()
                outcomes = {
                    row.investigation_id: row
                    for row in sess.scalars(select(ResolutionOutcomeRow)).all()
                }
                for dec in dec_rows:
                    out = outcomes.get(dec.investigation_id)
                    extra = " ".join(
                        part
                        for part in (
                            out.confirmed_root_cause if out else None,
                            out.solution_applied if out else None,
                        )
                        if part
                    )
                    hay = (
                        f"{dec.incident_summary} {' '.join(dec.confirmed_facts_json)} {extra}"
                    ).lower()
                    is_ver = (
                        dec.verification_status == "observations_verified"
                        and out is not None
                        and out.resolved
                    )
                    if verified_only and not is_ver:
                        continue
                    if all(tok in hay for tok in tokens):
                        hits.append(
                            MemoryHit(
                                category="episodic",
                                item_id=str(dec.investigation_id),
                                title=dec.incident_summary[:200],
                                snippet=dec.incident_summary[:240],
                                verified=is_ver,
                            )
                        )
            if category in {None, "semantic"}:
                for sem in sess.scalars(select(SemanticMemoryRow).limit(200)).all():
                    hay = f"{sem.topic} {sem.protocol} {sem.procedure}".lower()
                    if verified_only and not sem.verified:
                        continue
                    if all(tok in hay for tok in tokens):
                        hits.append(
                            MemoryHit(
                                category="semantic",
                                item_id=str(sem.id),
                                title=sem.topic,
                                snippet=sem.procedure[:240],
                                verified=sem.verified,
                            )
                        )
            if category in {None, "procedural"}:
                for proc in sess.scalars(select(ProceduralWorkflowRow).limit(200)).all():
                    hay = f"{proc.name} {proc.intent} {' '.join(proc.tool_sequence_json)}".lower()
                    if verified_only and not proc.verified:
                        continue
                    if all(tok in hay for tok in tokens):
                        hits.append(
                            MemoryHit(
                                category="procedural",
                                item_id=str(proc.id),
                                title=proc.name,
                                snippet=f"{proc.intent}: {', '.join(proc.tool_sequence_json)}",
                                verified=proc.verified,
                            )
                        )
        return tuple(hits[:bounded])
