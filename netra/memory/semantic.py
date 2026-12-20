"""Category 3 Semantic Memory: persistent protocol knowledge and troubleshooting procedures."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import AwareDatetime
from sqlalchemy import select

from netra.agents.knowledge import _KNOWLEDGE_BASE
from netra.config import Contract
from netra.database.models import SemanticMemoryRow
from netra.database.session import Database, ensure_utc
from netra.memory.retrieval import MemoryRetriever
from netra.policies.redaction import redact_text


class SemanticRecord(Contract):
    id: UUID
    topic: str
    protocol: str
    trigger_codes: tuple[str, ...]
    procedure: str
    verify_with: str
    verified: bool
    updated_at: AwareDatetime


class SemanticMemory:
    """Stores and indexes curated networking knowledge (strictly distinct from observations)."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._retriever = MemoryRetriever(db)

    def seed_defaults(self) -> int:
        """Idempotently load curated protocol entries from NetworkKnowledgeAgent."""
        inserted = 0
        for entry in _KNOWLEDGE_BASE:
            _, created = self.upsert(
                topic=entry.topic,
                protocol=entry.protocol,
                trigger_codes=entry.trigger_codes,
                procedure=entry.procedure,
                verify_with=entry.verify_with,
                verified=True,
            )
            if created:
                inserted += 1
        return inserted

    def upsert(
        self,
        *,
        topic: str,
        protocol: str,
        trigger_codes: tuple[str, ...],
        procedure: str,
        verify_with: str,
        verified: bool = True,
    ) -> tuple[SemanticRecord, bool]:
        now = datetime.now(UTC)
        safe_topic = redact_text(topic, redact_network=False)[:128]
        safe_proto = redact_text(protocol, redact_network=False)[:64]
        safe_proc = redact_text(procedure, redact_network=False)[:2048]
        safe_verify = redact_text(verify_with, redact_network=False)[:256]
        created = False

        with self._db.session(write=True) as sess:
            row = sess.scalar(
                select(SemanticMemoryRow).where(SemanticMemoryRow.topic == safe_topic)
            )
            if row is None:
                row = SemanticMemoryRow(
                    id=uuid4(),
                    topic=safe_topic,
                    protocol=safe_proto,
                    trigger_codes_json=list(trigger_codes),
                    procedure=safe_proc,
                    verify_with=safe_verify,
                    verified=verified,
                    updated_at=now,
                )
                sess.add(row)
                created = True
            else:
                row.protocol = safe_proto
                row.trigger_codes_json = list(trigger_codes)
                row.procedure = safe_proc
                row.verify_with = safe_verify
                row.verified = verified
                row.updated_at = now
            row_id = row.id

        self._retriever.upsert_fts_entry(
            category="semantic",
            item_id=str(row_id),
            title=safe_topic,
            content=f"{safe_proto} {' '.join(trigger_codes)} {safe_proc} {safe_verify}",
            verified=verified,
        )
        return (
            SemanticRecord(
                id=row_id,
                topic=safe_topic,
                protocol=safe_proto,
                trigger_codes=trigger_codes,
                procedure=safe_proc,
                verify_with=safe_verify,
                verified=verified,
                updated_at=now,
            ),
            created,
        )

    def search(self, query: str, *, limit: int = 10) -> tuple[SemanticRecord, ...]:
        hits = self._retriever.search(query, category="semantic", verified_only=True, limit=limit)
        if not hits:
            return ()
        ids = [UUID(h.item_id) for h in hits]
        with self._db.session() as sess:
            rows = sess.scalars(
                select(SemanticMemoryRow).where(SemanticMemoryRow.id.in_(ids))
            ).all()
            by_id = {row.id: row for row in rows}
        return tuple(
            SemanticRecord(
                id=by_id[eid].id,
                topic=by_id[eid].topic,
                protocol=by_id[eid].protocol,
                trigger_codes=tuple(by_id[eid].trigger_codes_json),
                procedure=by_id[eid].procedure,
                verify_with=by_id[eid].verify_with,
                verified=by_id[eid].verified,
                updated_at=ensure_utc(by_id[eid].updated_at),
            )
            for eid in ids
            if eid in by_id
        )
