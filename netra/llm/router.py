"""Privacy-, quota-, capability-, and quality-aware model router without fallback loops."""

from collections.abc import Mapping
from datetime import datetime, timedelta

from netra.audit import Reason
from netra.llm.base import LLMRequest, ModelSpec, ProviderAdapter
from netra.llm.circuit_breaker import CircuitBreaker, ProviderStats
from netra.llm.providers.llama_local import MODEL_ID, LlamaLocalAdapter
from netra.llm.providers.synthetic import SyntheticAdapter
from netra.policies import PolicyEngine

# Only audited offline implementations can run. Exact types exclude subclasses
# that replace the worker with a network call. SyntheticAdapter never does I/O.
_OFFLINE_ADAPTERS = (LlamaLocalAdapter, SyntheticAdapter)


def _policy_provider_name(adapter_name: str) -> str:
    return "llama_cpp" if adapter_name == "llama_cpp_server" else adapter_name


class ModelRouter:
    """Rank verified zero-cost model candidates deterministically per request."""

    def __init__(self, policy: PolicyEngine, breaker: CircuitBreaker) -> None:
        self._policy = policy
        self._breaker = breaker

    def denial(
        self,
        adapter: ProviderAdapter,
        now: datetime,
        window: timedelta,
        spec: ModelSpec | None = None,
    ) -> Reason | None:
        provider = _policy_provider_name(adapter.name)
        if denied := self._policy.check_model_terms(
            adapter.terms(), provider=provider, now=now, window=window
        ):
            return denied
        if type(adapter) not in _OFFLINE_ADAPTERS or adapter.delivery != "local":
            return Reason.UNTRUSTED
        if spec is None:
            return None
        if (
            spec.provider != adapter.name
            or spec.engine != adapter.engine
            or spec.delivery != adapter.delivery
            or (isinstance(adapter, LlamaLocalAdapter) and spec.model_id != MODEL_ID)
        ):
            return Reason.UNTRUSTED
        return self._policy.check_model_terms(spec.terms, provider=provider, now=now, window=window)

    def rank(
        self,
        request: LLMRequest,
        adapters: Mapping[str, ProviderAdapter],
        *,
        used_calls: Mapping[str, int],
        daily_limit: int,
        stats: Mapping[str, ProviderStats],
        now: datetime,
        privacy_required: bool,
        max_candidates: int = 4,
    ) -> tuple[tuple[ProviderAdapter, ModelSpec], ...]:
        if max_candidates <= 0:
            return ()
        window = timedelta(seconds=request.timeout_seconds)
        scored: list[tuple[float, int, ProviderAdapter, ModelSpec]] = []
        seen_providers: set[str] = set()

        for index, (name, adapter) in enumerate(adapters.items()):
            if name == "python" or name in seen_providers:
                continue
            if name != adapter.name or self.denial(adapter, now, window):
                continue
            if self._breaker.is_open(name):
                continue
            if daily_limit <= 0 or used_calls.get(name, 0) >= daily_limit:
                continue

            catalog = adapter.models()
            verified = tuple(m for m in catalog if self.denial(adapter, now, window, m) is None)
            eligible = self._pick_model(request, verified, privacy_required=privacy_required)
            if eligible is None:
                continue

            seen_providers.add(name)
            score = self._score(
                eligible,
                request=request,
                provider_stats=stats.get(name),
                failure_rate=self._breaker.failure_rate(name),
                remaining_ratio=max(0.0, 1.0 - used_calls.get(name, 0) / max(1, daily_limit)),
            )
            scored.append((score, -index, adapter, eligible))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return tuple((adapter, spec) for _, _, adapter, spec in scored[:max_candidates])

    def _pick_model(
        self,
        request: LLMRequest,
        catalog: tuple[ModelSpec, ...],
        *,
        privacy_required: bool,
    ) -> ModelSpec | None:
        estimated_chars = sum(len(m.content) for m in request.messages)
        estimated_tokens = max(1, estimated_chars // 4) + request.max_tokens
        for spec in catalog:
            if request.model_id and spec.model_id != request.model_id:
                continue
            if privacy_required and (spec.delivery != "local" or not spec.privacy_safe):
                continue
            if spec.context_window < estimated_tokens:
                continue
            if request.json_schema is not None and not spec.supports_structured_output:
                continue
            if request.tools and not spec.supports_tools:
                continue
            if request.stream and not spec.supports_streaming:
                continue
            return spec
        return None

    def _score(
        self,
        spec: ModelSpec,
        *,
        request: LLMRequest,
        provider_stats: ProviderStats | None,
        failure_rate: float,
        remaining_ratio: float,
    ) -> float:
        quality = spec.networking_quality
        if request.json_schema is not None:
            quality = 0.5 * quality + 0.5 * spec.structured_reliability
        if request.tools:
            quality = 0.5 * quality + 0.5 * spec.tool_reliability
        if provider_stats is not None and request.task_category in provider_stats.quality_scores:
            measured = provider_stats.quality_scores[request.task_category]
            quality = 0.4 * quality + 0.6 * measured

        latency_bonus = 0.1
        if provider_stats is not None and provider_stats.mean_latency_ms is not None:
            latency_bonus = max(0.0, 0.2 - min(provider_stats.mean_latency_ms, 4000.0) / 20_000.0)
        local_bonus = 0.12 if spec.delivery == "local" else 0.0
        return quality + 0.25 * remaining_ratio + latency_bonus + local_bonus - 0.6 * failure_rate
