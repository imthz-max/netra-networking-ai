"""A per-stream rolling baseline for observed aggregate traffic in bits per second."""

from collections import deque
from math import isfinite
from statistics import median


class Baseline:
    def __init__(self) -> None:
        self._history: deque[float] = deque(maxlen=30)

    @property
    def median(self) -> float | None:
        return median(self._history) if self._history else None

    def observe(self, bits_per_second: float) -> bool:
        """Compare with prior samples, then retain this observation even if unusual."""
        if (
            isinstance(bits_per_second, bool)
            or not isinstance(bits_per_second, int | float)
            or not isfinite(bits_per_second)
            or bits_per_second < 0
        ):
            raise ValueError("Expected a finite, nonnegative traffic rate")

        unusual = False
        if len(self._history) >= 5:
            center = median(self._history)
            mad = median(abs(sample - center) for sample in self._history)
            # Require a rise above the usual variation, 50% and a 64 kbit/s noise floor.
            unusual = bits_per_second - center > max(6 * mad, center / 2, 64_000)
        self._history.append(bits_per_second)
        return unusual
