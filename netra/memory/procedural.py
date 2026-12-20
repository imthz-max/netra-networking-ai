"""Category 4 Procedural Memory: outcome-ranked troubleshooting tool workflows."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import AwareDatetime
from sqlalchemy import select

from netra.config import Contract
from netra.database.models import ProceduralWorkflowRow
from netra.database.session import Database, ensure_utc
from netra.llm.contracts import Intent
from netra.memory.retrieval import MemoryRetriever
from netra.policies.redaction import redact_text


class WorkflowRecord(Contract):
    id: UUID
    name: str
    intent: Intent
    tool_sequence: tuple[str, ...]
    preconditions: str = ""
    resolved_count: int
    unresolved_count: int
    success_rate: float
    verified: bool
    last_used_at: AwareDatetime


class ProceduralMemory:
    """Stores and ranks diagnostic workflows using verified historical outcomes."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._retriever = MemoryRetriever(db)

    @staticmethod
    def _success_rate(resolved: int, unresolved: int) -> float:
        return round((resolved + 1.0) / (resolved + unresolved + 2.0), 4)

    def record_outcome(
        self,
        *,
        intent: Intent,
        tool_sequence: tuple[str, ...],
        resolved: bool,
        name: str | None = None,
        preconditions: str = "",
        now: datetime | None = None,
    ) -> WorkflowRecord:
        ts = ensure_utc(now or datetime.now(UTC))
        cleaned_seq = tuple(dict.fromkeys(t for t in tool_sequence if t))
        if not cleaned_seq:
            raise ValueError("Procedural workflow requires at least one tool")
        workflow_name = redact_text(
            name or f"{intent.value}:{'->'.join(cleaned_seq)}", redact_network=False
        )[:128]
        safe_pre = redact_text(preconditions, redact_network=False)[:256]

        with self._db.session(write=True) as sess:
            row = sess.scalar(
                select(ProceduralWorkflowRow).where(ProceduralWorkflowRow.name == workflow_name)
            )
            if row is None:
                row = ProceduralWorkflowRow(
                    id=uuid4(),
                    name=workflow_name,
                    intent=intent.value,
                    tool_sequence_json=list(cleaned_seq),
                    preconditions=safe_pre,
                    resolved_count=1 if resolved else 0,
                    unresolved_count=0 if resolved else 1,
                    verified=resolved,
                    last_used_at=ts,
                )
                sess.add(row)
            else:
                if resolved:
                    row.resolved_count += 1
                    row.verified = True
                else:
                    row.unresolved_count += 1
                row.last_used_at = ts
            rec_id = row.id
            res_cnt = row.resolved_count
            unres_cnt = row.unresolved_count
            ver_flag = row.verified

        self._retriever.upsert_fts_entry(
            category="procedural",
            item_id=str(rec_id),
            title=workflow_name,
            content=f"{intent.value} {' '.join(cleaned_seq)} {safe_pre}",
            verified=ver_flag,
        )
        return WorkflowRecord(
            id=rec_id,
            name=workflow_name,
            intent=intent,
            tool_sequence=cleaned_seq,
            preconditions=safe_pre,
            resolved_count=res_cnt,
            unresolved_count=unres_cnt,
            success_rate=self._success_rate(res_cnt, unres_cnt),
            verified=ver_flag,
            last_used_at=ts,
        )

    def recommend_workflows(self, intent: Intent, *, limit: int = 5) -> tuple[WorkflowRecord, ...]:
        bounded = max(1, min(limit, 50))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(ProceduralWorkflowRow).where(ProceduralWorkflowRow.intent == intent.value)
            ).all()
        records = [
            WorkflowRecord(
                id=row.id,
                name=row.name,
                intent=Intent(row.intent),
                tool_sequence=tuple(row.tool_sequence_json),
                preconditions=row.preconditions,
                resolved_count=row.resolved_count,
                unresolved_count=row.unresolved_count,
                success_rate=self._success_rate(row.resolved_count, row.unresolved_count),
                verified=row.verified,
                last_used_at=ensure_utc(row.last_used_at),
            )
            for row in rows
        ]
        records.sort(key=lambda r: (r.success_rate, r.resolved_count), reverse=True)
        return tuple(records[:bounded])
