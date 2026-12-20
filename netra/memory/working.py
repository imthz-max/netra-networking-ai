"""Category 1 Working Memory: bounded in-flight investigation checkpoints & crash recovery."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select

from netra.core.orchestrator import OrchestrationCheckpoint
from netra.core.state_machine import TERMINAL_STATES
from netra.database.models import InvestigationRow
from netra.database.repositories import DatabaseCheckpointStore
from netra.database.session import Database, ensure_utc
from netra.schemas.common import LifecycleState


class WorkingMemory:
    """Stores active investigation state, bounded messages, and interrupted-job recovery."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._store = DatabaseCheckpointStore(db)

    @property
    def checkpoint_store(self) -> DatabaseCheckpointStore:
        return self._store

    def save_checkpoint(self, checkpoint: OrchestrationCheckpoint) -> None:
        self._store.save_checkpoint(checkpoint)

    def load_checkpoint(self, investigation_id: UUID) -> OrchestrationCheckpoint | None:
        return self._store.load_checkpoint(investigation_id)

    def list_active(self, limit: int = 30) -> tuple[OrchestrationCheckpoint, ...]:
        bounded = max(1, min(limit, 100))
        terminal = {s.value for s in TERMINAL_STATES}
        with self._db.session() as sess:
            rows = sess.scalars(
                select(InvestigationRow)
                .where(InvestigationRow.state.not_in(terminal))
                .order_by(InvestigationRow.updated_at.desc())
                .limit(bounded)
            ).all()
            ids = [row.id for row in rows]
        results: list[OrchestrationCheckpoint] = []
        for inv_id in ids:
            cp = self._store.load_checkpoint(inv_id)
            if cp is not None:
                results.append(cp)
        return tuple(results)

    def recover_stale(
        self, *, max_age: timedelta = timedelta(minutes=5), now: datetime | None = None
    ) -> tuple[UUID, ...]:
        """Mark stale interrupted probes FAILED without replaying probes."""
        current = ensure_utc(now or datetime.now(UTC))
        cutoff = current - max_age
        terminal = {s.value for s in TERMINAL_STATES}
        failed_ids: list[UUID] = []
        with self._db.session(write=True) as sess:
            rows = sess.scalars(
                select(InvestigationRow).where(
                    InvestigationRow.state.not_in(
                        terminal | {LifecycleState.WAITING_FOR_APPROVAL.value}
                    )
                )
            ).all()
            for row in rows:
                if ensure_utc(row.updated_at) <= cutoff:
                    row.state = LifecycleState.FAILED.value
                    row.updated_at = current
                    failed_ids.append(row.id)
        return tuple(failed_ids)
