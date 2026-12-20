"""Category 5 Model Performance Memory: zero-cost provider usage & benchmark tracking."""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal

from sqlalchemy import select

from netra.database.models import ModelEvaluationRow, ProviderUsageRow
from netra.database.session import Database, ensure_utc
from netra.schemas.governance import ModelEvaluationRecord, ProviderUsageRecord


class ModelPerformanceMemory:
    """Persists offline/online benchmark quality metrics and $0.00 provider quota usage."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def record_evaluation(self, record: ModelEvaluationRecord) -> None:
        with self._db.session(write=True) as sess:
            sess.add(
                ModelEvaluationRow(
                    id=record.id,
                    provider=record.provider,
                    model_id=record.model_id,
                    dataset=record.dataset,
                    split=record.split,
                    accuracy=record.accuracy,
                    json_compliance=record.json_compliance,
                    mean_latency_ms=record.mean_latency_ms,
                    evaluated_at=ensure_utc(record.evaluated_at),
                )
            )

    def record_usage(self, record: ProviderUsageRecord) -> None:
        """Persist daily request/token counters while strictly enforcing USD 0.00 spend."""
        if record.estimated_cost_usd != Decimal("0.00"):
            raise ValueError("API spend must remain exact Decimal('0.00')")
        now = datetime.now(UTC)
        with self._db.session(write=True) as sess:
            existing = sess.scalar(
                select(ProviderUsageRow).where(
                    ProviderUsageRow.provider == record.provider,
                    ProviderUsageRow.model_id == record.model_id,
                    ProviderUsageRow.day_utc == record.day_utc,
                )
            )
            if existing is None:
                sess.add(
                    ProviderUsageRow(
                        id=record.id,
                        provider=record.provider,
                        model_id=record.model_id,
                        day_utc=record.day_utc,
                        requests_count=record.requests_count,
                        prompt_tokens=record.prompt_tokens,
                        completion_tokens=record.completion_tokens,
                        estimated_cost_usd=Decimal("0.00"),
                        updated_at=now,
                    )
                )
            else:
                existing.requests_count += record.requests_count
                existing.prompt_tokens += record.prompt_tokens
                existing.completion_tokens += record.completion_tokens
                existing.estimated_cost_usd = Decimal("0.00")
                existing.updated_at = now

    def list_evaluations(
        self, *, provider: str | None = None, limit: int = 50
    ) -> tuple[ModelEvaluationRecord, ...]:
        bounded = max(1, min(limit, 200))
        stmt = select(ModelEvaluationRow).order_by(ModelEvaluationRow.evaluated_at.desc())
        if provider is not None:
            stmt = stmt.where(ModelEvaluationRow.provider == provider)
        with self._db.session() as sess:
            rows = sess.scalars(stmt.limit(bounded)).all()
        return tuple(
            ModelEvaluationRecord(
                id=row.id,
                provider=row.provider,
                model_id=row.model_id,
                dataset=row.dataset,
                split="development" if row.split == "development" else "held_out",
                accuracy=row.accuracy,
                json_compliance=row.json_compliance,
                mean_latency_ms=row.mean_latency_ms,
                evaluated_at=ensure_utc(row.evaluated_at),
            )
            for row in rows
        )

    def list_usage(
        self, *, day_utc: str | None = None, limit: int = 50
    ) -> tuple[ProviderUsageRecord, ...]:
        bounded = max(1, min(limit, 200))
        stmt = select(ProviderUsageRow).order_by(ProviderUsageRow.day_utc.desc())
        if day_utc is not None:
            stmt = stmt.where(ProviderUsageRow.day_utc == day_utc)
        with self._db.session() as sess:
            rows = sess.scalars(stmt.limit(bounded)).all()
        return tuple(
            ProviderUsageRecord(
                id=row.id,
                provider=row.provider,
                model_id=row.model_id,
                day_utc=row.day_utc,
                requests_count=row.requests_count,
                prompt_tokens=row.prompt_tokens,
                completion_tokens=row.completion_tokens,
                estimated_cost_usd=Decimal("0.00"),
            )
            for row in rows
        )

    def quality_scores(
        self, *, split: Literal["development", "held_out"] = "development"
    ) -> dict[str, float]:
        """Compute per-provider composite score in [0, 1] for router calibration."""
        with self._db.session() as sess:
            rows = sess.scalars(
                select(ModelEvaluationRow).where(ModelEvaluationRow.split == split)
            ).all()
        buckets: dict[str, list[float]] = {}
        for row in rows:
            composite = 0.7 * row.accuracy + 0.3 * row.json_compliance
            buckets.setdefault(row.provider, []).append(composite)
        return {
            provider: round(sum(vals) / len(vals), 4) for provider, vals in buckets.items() if vals
        }
