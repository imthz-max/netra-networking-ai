"""Category 2 Episodic Memory: incident history, verified outcomes, and user feedback."""

from datetime import UTC, datetime
from uuid import UUID

from pydantic import AwareDatetime
from sqlalchemy import select

from netra.config import Contract
from netra.database.models import IncidentRow, InvestigationRow, ResolutionOutcomeRow
from netra.database.repositories import (
    InvestigationRepository,
    PersistedInvestigation,
    PersistedOutcome,
)
from netra.database.session import Database, ensure_utc
from netra.llm.contracts import Intent
from netra.memory.procedural import ProceduralMemory
from netra.memory.retrieval import MemoryRetriever
from netra.policies.redaction import redact_text
from netra.schemas.common import LifecycleState, VerificationStatus


class EpisodicRecord(Contract):
    """Historical incident record explicitly separating verified history from unverified claims."""

    investigation_id: UUID
    intent: Intent
    incident_summary: str
    verification_status: VerificationStatus
    resolved: bool | None = None
    confirmed_root_cause: str | None = None
    solution_applied: str | None = None
    historical_unverified: bool
    recorded_at: AwareDatetime


class EpisodicMemory:
    """Stores past incidents, user feedback, and resolution outcomes for future triage."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._repo = InvestigationRepository(db)
        self._retriever = MemoryRetriever(db)
        self._procedural = ProceduralMemory(db)

    def record_feedback(
        self,
        investigation_id: UUID,
        *,
        resolved: bool,
        confirmed_root_cause: str | None = None,
        solution_applied: str | None = None,
        notes: str | None = None,
        now: datetime | None = None,
    ) -> PersistedOutcome:
        """Persist human resolution feedback and update procedural outcome weights."""
        ts = ensure_utc(now or datetime.now(UTC))
        safe_cause = (
            redact_text(confirmed_root_cause, redact_network=False)[:512]
            if confirmed_root_cause
            else None
        )
        safe_sol = (
            redact_text(solution_applied, redact_network=False)[:512] if solution_applied else None
        )
        safe_notes = redact_text(notes, redact_network=False)[:1024] if notes else None

        intent_val: str | None = None
        tools_used: list[str] = []
        dec_verified = False

        with self._db.session(write=True) as sess:
            inv = sess.get(InvestigationRow, investigation_id)
            if inv is None or inv.state != LifecycleState.COMPLETED.value:
                raise KeyError(investigation_id)

            intent_val = inv.intent
            tools_used = [e.tool for e in inv.evidence_records if e.status == "ok"]
            dec_verified = bool(
                inv.decision is not None
                and inv.decision.verification_status
                == VerificationStatus.OBSERVATIONS_VERIFIED.value
            )

            outcome_row = inv.resolution_outcome
            if outcome_row is None:
                outcome_row = ResolutionOutcomeRow(
                    investigation_id=investigation_id,
                    incident_id=inv.incident_id,
                    resolved=resolved,
                    confirmed_root_cause=safe_cause,
                    solution_applied=safe_sol,
                    notes=safe_notes,
                    recorded_at=ts,
                )
                sess.add(outcome_row)
                sess.flush()
            else:
                outcome_row.resolved = resolved
                outcome_row.confirmed_root_cause = safe_cause
                outcome_row.solution_applied = safe_sol
                outcome_row.notes = safe_notes
                outcome_row.recorded_at = ts

            if inv.incident_id is not None:
                inc = sess.get(IncidentRow, inv.incident_id)
                if inc is not None:
                    inc.status = "resolved" if resolved else "open"
                    inc.resolved_at = ts if resolved else None
                    if safe_cause:
                        inc.root_cause_summary = safe_cause

            summary_text = inv.decision.incident_summary if inv.decision is not None else inv.intent
            outcome_id = outcome_row.id
            inc_id = outcome_row.incident_id

        # Refresh FTS5 with outcome feedback and train procedural workflow selection weights.
        if self._db.is_sqlite:
            fts_content = " ".join(
                part
                for part in (
                    intent_val or "",
                    summary_text,
                    safe_cause or "",
                    safe_sol or "",
                    "resolved" if resolved else "unresolved",
                    *tools_used,
                )
                if part
            )
            self._retriever.upsert_fts_entry(
                category="episodic",
                item_id=str(investigation_id),
                title=summary_text[:200],
                content=fts_content,
                verified=bool(resolved and dec_verified),
            )

        if intent_val and tools_used:
            self._procedural.record_outcome(
                intent=Intent(intent_val),
                tool_sequence=tuple(dict.fromkeys(tools_used)),
                resolved=resolved,
                now=ts,
            )

        return PersistedOutcome(
            id=outcome_id,
            investigation_id=investigation_id,
            incident_id=inc_id,
            resolved=resolved,
            confirmed_root_cause=safe_cause,
            solution_applied=safe_sol,
            notes=safe_notes,
            recorded_at=ts,
        )

    @staticmethod
    def _to_record(
        inv: PersistedInvestigation, *, verified_only: bool = False
    ) -> EpisodicRecord | None:
        if inv.decision is None:
            return None
        dec = inv.decision
        out = inv.outcome
        is_verified = (
            dec.verification_status == VerificationStatus.OBSERVATIONS_VERIFIED
            and out is not None
            and out.resolved
        )
        if verified_only and not is_verified:
            return None
        return EpisodicRecord(
            investigation_id=inv.summary.id,
            intent=inv.summary.intent,
            incident_summary=dec.incident_summary,
            verification_status=dec.verification_status,
            resolved=out.resolved if out is not None else None,
            confirmed_root_cause=out.confirmed_root_cause if out is not None else None,
            solution_applied=out.solution_applied if out is not None else None,
            historical_unverified=not is_verified,
            recorded_at=inv.summary.updated_at,
        )

    def search_incidents(
        self,
        query: str,
        *,
        verified_only: bool = False,
        limit: int = 10,
    ) -> tuple[EpisodicRecord, ...]:
        hits = self._retriever.search(
            query, category="episodic", verified_only=verified_only, limit=limit
        )
        records: list[EpisodicRecord] = []
        for hit in hits:
            inv = self._repo.get_investigation(UUID(hit.item_id))
            if inv is None:
                continue
            rec = self._to_record(inv, verified_only=verified_only)
            if rec is not None:
                records.append(rec)
        return tuple(records)

    def recent(self, limit: int = 20, *, verified_only: bool = False) -> tuple[EpisodicRecord, ...]:
        bounded = max(1, min(limit, 100))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(InvestigationRow)
                .where(InvestigationRow.state == LifecycleState.COMPLETED.value)
                .order_by(InvestigationRow.updated_at.desc())
                .limit(bounded)
            ).all()
            ids = [row.id for row in rows]
        records: list[EpisodicRecord] = []
        for inv_id in ids:
            inv = self._repo.get_investigation(inv_id)
            if inv is None:
                continue
            rec = self._to_record(inv, verified_only=verified_only)
            if rec is not None:
                records.append(rec)
        return tuple(records)
