"""Persisted rolling median/MAD statistical baselines for autonomous monitoring."""

from collections import deque
from datetime import UTC, datetime
from math import isfinite
from statistics import median
from typing import Final

from netra.database.session import Database
from netra.memory.baseline_store import BaselineHistoryMemory
from netra.schemas.network import BaselineSnapshot

_DEFAULT_NOISE_FLOORS: Final[dict[str, float]] = {
    "throughput_bps": 64_000.0,
    "dns_ms": 50.0,
    "tcp_latency_ms": 50.0,
    "ping_avg_ms": 40.0,
    "jitter_ms": 15.0,
    "packet_loss_pct": 1.0,
}


class RollingBaseline:
    """Bounded median + MAD anomaly detector for a single nonnegative numeric stream."""

    def __init__(
        self,
        metric: str,
        *,
        scope: str = "host",
        simulated: bool = False,
        window_size: int = 30,
        noise_floor: float | None = None,
        initial: BaselineSnapshot | None = None,
    ) -> None:
        if window_size < 5:
            raise ValueError("window_size must be at least 5")
        if initial is not None and initial.simulated != simulated:
            raise ValueError("Cannot mix simulated and live baseline snapshots")
        self.metric = metric
        self.scope = scope
        self.simulated = simulated
        self._window: deque[float] = deque(maxlen=window_size)
        self._noise_floor = (
            noise_floor if noise_floor is not None else _DEFAULT_NOISE_FLOORS.get(metric, 1.0)
        )
        self._persisted_count = initial.sample_count if initial is not None else 0
        self._persisted_median = initial.median_value if initial is not None else None
        self._persisted_mad = initial.mad_value if initial is not None else None
        self._updated_at = initial.updated_at if initial is not None else datetime.now(UTC)

    @property
    def sample_count(self) -> int:
        return self._persisted_count

    @property
    def median_value(self) -> float | None:
        if self._window:
            return median(self._window)
        return self._persisted_median

    @property
    def mad_value(self) -> float | None:
        if self._window:
            center = median(self._window)
            return median(abs(val - center) for val in self._window)
        return self._persisted_mad

    def snapshot(self) -> BaselineSnapshot:
        return BaselineSnapshot(
            metric=self.metric,
            scope=self.scope,
            sample_count=self._persisted_count,
            median_value=self.median_value,
            mad_value=self.mad_value,
            updated_at=self._updated_at,
            simulated=self.simulated,
        )

    def observe(
        self, value: float, *, timestamp: datetime | None = None
    ) -> tuple[bool, BaselineSnapshot]:
        """Evaluate value against prior baseline stats, then append value to window."""
        if (
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not isfinite(value)
            or value < 0
        ):
            raise ValueError(f"Expected finite nonnegative sample for {self.metric}")

        center: float | None = None
        mad = 0.0
        if len(self._window) >= 5:
            center = median(self._window)
            mad = median(abs(sample - center) for sample in self._window)
        elif self._persisted_count >= 5 and self._persisted_median is not None:
            center = self._persisted_median
            mad = self._persisted_mad or 0.0

        anomalous = False
        if center is not None:
            threshold = max(6.0 * mad, center * 0.5, self._noise_floor)
            anomalous = (value - center) > threshold

        self._window.append(float(value))
        self._persisted_count += 1
        self._updated_at = (timestamp or datetime.now(UTC)).astimezone(UTC)
        self._persisted_median = self.median_value
        self._persisted_mad = self.mad_value
        return anomalous, self.snapshot()


class PersistedBaselineTracker:
    """Manages multiple metric baselines backed by Phase 6 BaselineHistoryMemory."""

    def __init__(
        self,
        *,
        db: Database | None = None,
        scope: str = "host",
        simulated: bool = False,
        window_size: int = 30,
    ) -> None:
        self._memory = BaselineHistoryMemory(db) if db is not None else None
        self.scope = scope
        self.simulated = simulated
        self._window_size = window_size
        self._streams: dict[str, RollingBaseline] = {}
        if self._memory is not None:
            self.load_from_db()

    def load_from_db(self) -> int:
        if self._memory is None:
            return 0
        loaded = 0
        for snap in self._memory.list_baselines(simulated=self.simulated):
            if snap.scope != self.scope:
                continue
            self._streams[snap.metric] = RollingBaseline(
                snap.metric,
                scope=self.scope,
                simulated=self.simulated,
                window_size=self._window_size,
                initial=snap,
            )
            loaded += 1
        return loaded

    def get(self, metric: str) -> RollingBaseline:
        stream = self._streams.get(metric)
        if stream is None:
            initial = (
                self._memory.get_baseline(metric, scope=self.scope, simulated=self.simulated)
                if self._memory is not None
                else None
            )
            stream = RollingBaseline(
                metric,
                scope=self.scope,
                simulated=self.simulated,
                window_size=self._window_size,
                initial=initial,
            )
            self._streams[metric] = stream
        return stream

    def observe(
        self, metric: str, value: float, *, timestamp: datetime | None = None
    ) -> tuple[bool, BaselineSnapshot]:
        stream = self.get(metric)
        anomalous, snap = stream.observe(value, timestamp=timestamp)
        if self._memory is not None:
            self._memory.upsert_baseline(snap)
        return anomalous, snap

    def snapshots(self) -> tuple[BaselineSnapshot, ...]:
        return tuple(stream.snapshot() for stream in self._streams.values())
