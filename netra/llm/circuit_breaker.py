"""Per-provider circuit breaker with exponential jitter backoff."""

import random
import time
from dataclasses import dataclass, field


@dataclass
class _State:
    consecutive_failures: int = 0
    total_attempts: int = 0
    total_failures: int = 0
    retry_at: float = 0.0


class CircuitBreaker:
    def __init__(self, *, max_exponent: int = 7) -> None:
        self._max_exponent = max_exponent
        self._states: dict[str, _State] = {}

    def _get(self, provider: str) -> _State:
        if provider not in self._states:
            self._states[provider] = _State()
        return self._states[provider]

    def is_open(self, provider: str, now_monotonic: float | None = None) -> bool:
        current = time.monotonic() if now_monotonic is None else now_monotonic
        return current < self._get(provider).retry_at

    def record_success(self, provider: str) -> None:
        state = self._get(provider)
        state.consecutive_failures = 0
        state.total_attempts += 1
        state.retry_at = 0.0

    def record_failure(self, provider: str, now_monotonic: float | None = None) -> float:
        current = time.monotonic() if now_monotonic is None else now_monotonic
        state = self._get(provider)
        state.consecutive_failures = min(self._max_exponent, state.consecutive_failures + 1)
        state.total_attempts += 1
        state.total_failures += 1
        delay = float(random.uniform(0.75, 1.25) * (2**state.consecutive_failures))
        state.retry_at = current + delay
        return delay

    def failure_rate(self, provider: str) -> float:
        state = self._states.get(provider)
        if state is None or state.total_attempts == 0:
            return 0.0
        return state.total_failures / state.total_attempts


@dataclass
class ProviderStats:
    """In-memory provider latency and reliability tracker for routing."""

    latencies_ms: list[float] = field(default_factory=list)
    quality_scores: dict[str, float] = field(default_factory=dict)

    def record_latency(self, latency_ms: float) -> None:
        self.latencies_ms.append(latency_ms)
        if len(self.latencies_ms) > 32:
            self.latencies_ms.pop(0)

    @property
    def mean_latency_ms(self) -> float | None:
        if not self.latencies_ms:
            return None
        return sum(self.latencies_ms) / len(self.latencies_ms)
