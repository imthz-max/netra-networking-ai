"""Category 6 Network Baseline History Memory: observations, baselines, and anomalies."""

from typing import Literal, cast
from uuid import UUID

from sqlalchemy import select

from netra.database.models import (
    AnomalyRow,
    EvidenceRecordRow,
    MonitoringBaselineRow,
    NetworkObservationRow,
)
from netra.database.session import Database, ensure_utc
from netra.policies.redaction import redact_text
from netra.schemas.common import Severity
from netra.schemas.network import AnomalyEvent, BaselineSnapshot, NetworkObservation


class BaselineHistoryMemory:
    """Persists network telemetry observations, rolling median/MAD baselines, and anomalies."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save_observation(
        self, observation: NetworkObservation, *, investigation_id: UUID | None = None
    ) -> None:
        with self._db.session(write=True) as sess:
            sess.add(
                NetworkObservationRow(
                    id=observation.id,
                    investigation_id=investigation_id,
                    timestamp=ensure_utc(observation.timestamp),
                    category=observation.category,
                    status=observation.status,
                    values_json=dict(observation.values),
                    simulated=observation.simulated,
                )
            )

    def upsert_baseline(self, baseline: BaselineSnapshot) -> None:
        ts = ensure_utc(baseline.updated_at)
        with self._db.session(write=True) as sess:
            row = sess.scalar(
                select(MonitoringBaselineRow).where(
                    MonitoringBaselineRow.metric == baseline.metric,
                    MonitoringBaselineRow.scope == baseline.scope,
                    MonitoringBaselineRow.simulated == baseline.simulated,
                )
            )
            if row is None:
                sess.add(
                    MonitoringBaselineRow(
                        metric=baseline.metric,
                        scope=baseline.scope,
                        sample_count=baseline.sample_count,
                        median_value=baseline.median_value,
                        mad_value=baseline.mad_value,
                        updated_at=ts,
                        simulated=baseline.simulated,
                    )
                )
            else:
                row.sample_count = baseline.sample_count
                row.median_value = baseline.median_value
                row.mad_value = baseline.mad_value
                row.updated_at = ts

    def get_baseline(
        self, metric: str, *, scope: str = "host", simulated: bool = False
    ) -> BaselineSnapshot | None:
        with self._db.session() as sess:
            row = sess.scalar(
                select(MonitoringBaselineRow).where(
                    MonitoringBaselineRow.metric == metric,
                    MonitoringBaselineRow.scope == scope,
                    MonitoringBaselineRow.simulated == simulated,
                )
            )
            if row is None:
                return None
            return BaselineSnapshot(
                metric=row.metric,
                scope=row.scope,
                sample_count=row.sample_count,
                median_value=row.median_value,
                mad_value=row.mad_value,
                updated_at=ensure_utc(row.updated_at),
                simulated=row.simulated,
            )

    def list_baselines(self, *, simulated: bool | None = None) -> tuple[BaselineSnapshot, ...]:
        stmt = select(MonitoringBaselineRow).order_by(MonitoringBaselineRow.updated_at.desc())
        if simulated is not None:
            stmt = stmt.where(MonitoringBaselineRow.simulated == simulated)
        with self._db.session() as sess:
            rows = sess.scalars(stmt.limit(100)).all()
        return tuple(
            BaselineSnapshot(
                metric=row.metric,
                scope=row.scope,
                sample_count=row.sample_count,
                median_value=row.median_value,
                mad_value=row.mad_value,
                updated_at=ensure_utc(row.updated_at),
                simulated=row.simulated,
            )
            for row in rows
        )

    def save_anomaly(self, anomaly: AnomalyEvent, *, incident_id: UUID | None = None) -> None:
        with self._db.session(write=True) as sess:
            ev_id = anomaly.evidence_id
            if ev_id is not None and sess.get(EvidenceRecordRow, ev_id) is None:
                ev_id = None
            sess.add(
                AnomalyRow(
                    id=anomaly.id,
                    timestamp=ensure_utc(anomaly.timestamp),
                    metric=anomaly.metric,
                    observed_value=anomaly.observed_value,
                    baseline_value=anomaly.baseline_value,
                    severity=anomaly.severity.value,
                    summary=redact_text(anomaly.summary, redact_network=False)[:256],
                    evidence_id=ev_id,
                    incident_id=incident_id,
                    simulated=anomaly.simulated,
                )
            )

    def list_anomalies(self, limit: int = 50) -> tuple[AnomalyEvent, ...]:
        bounded = max(1, min(limit, 200))
        with self._db.session() as sess:
            rows = sess.scalars(
                select(AnomalyRow).order_by(AnomalyRow.timestamp.desc()).limit(bounded)
            ).all()
        return tuple(
            AnomalyEvent(
                id=row.id,
                timestamp=ensure_utc(row.timestamp),
                metric=row.metric,
                observed_value=row.observed_value,
                baseline_value=row.baseline_value,
                severity=Severity(row.severity),
                summary=row.summary,
                evidence_id=row.evidence_id,
                simulated=row.simulated,
            )
            for row in rows
        )

    def list_observations(
        self,
        *,
        category: Literal[
            "interfaces", "route", "dns", "connectivity", "latency", "traffic", "devices"
        ]
        | None = None,
        limit: int = 50,
    ) -> tuple[NetworkObservation, ...]:
        bounded = max(1, min(limit, 200))
        stmt = select(NetworkObservationRow).order_by(NetworkObservationRow.timestamp.desc())
        if category is not None:
            stmt = stmt.where(NetworkObservationRow.category == category)
        with self._db.session() as sess:
            rows = sess.scalars(stmt.limit(bounded)).all()
        return tuple(
            NetworkObservation(
                id=row.id,
                timestamp=ensure_utc(row.timestamp),
                category=cast(
                    Literal[
                        "interfaces",
                        "route",
                        "dns",
                        "connectivity",
                        "latency",
                        "traffic",
                        "devices",
                    ],
                    row.category,
                ),
                status=cast(
                    Literal["ok", "denied", "timeout", "unavailable", "invalid", "rate_limited"],
                    row.status,
                ),
                values=cast(dict[str, int | float | bool | str | None], row.values_json),
                simulated=row.simulated,
            )
            for row in rows
        )
