"""Offline fault injection for the synthetic evaluation suite."""

from collections.abc import AsyncIterator
from typing import Literal

from netra.audit import Reason
from netra.core.exceptions import ProviderUnavailableError
from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage
from netra.llm.contracts import Engine
from netra.llm.registry import local_terms
from netra.policy import Terms


class SyntheticAdapter:
    """In-memory synthetic local provider used to test outage, invalid JSON, and rate limits."""

    def __init__(self, mode: Literal["outage", "invalid_json", "rate_limit"]) -> None:
        self._mode = mode

    @property
    def name(self) -> str:
        return "ollama"

    @property
    def engine(self) -> Engine:
        return "ollama"

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return "local"

    def terms(self) -> Terms:
        return local_terms()

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider="ollama",
                engine="ollama",
                model_id="sim-local-test",
                delivery="local",
                context_window=4096,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=False,
                privacy_safe=True,
                terms=local_terms(),
                networking_quality=0.95,
                structured_reliability=0.95,
                tool_reliability=0.95,
            ),
        )

    async def health(self) -> ProviderHealth:
        if self._mode == "outage":
            return ProviderHealth(provider="ollama", available=False, reason=Reason.UNAVAILABLE)
        if self._mode == "rate_limit":
            return ProviderHealth(provider="ollama", available=False, reason=Reason.QUOTA)
        return ProviderHealth(
            provider="ollama", available=True, latency_ms=1.0, discovered_models=("sim-local-test",)
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        return self.models()

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        if self._mode == "outage":
            raise ProviderUnavailableError(
                "Simulated local Ollama daemon outage", reason=Reason.UNAVAILABLE
            )
        if self._mode == "rate_limit":
            raise ProviderUnavailableError("Simulated free quota rate limit", reason=Reason.QUOTA)
        return LLMResponse(
            provider="ollama",
            engine="ollama",
            model_id=model_id or "sim-local-test",
            content="<<< NOT VALID JSON >>>",
            usage=TokenUsage(prompt_tokens=12, completion_tokens=8, total_tokens=20),
            latency_ms=4.0,
        )

    async def stream(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> AsyncIterator[str]:
        raise ProviderUnavailableError(
            "Streaming disabled in simulation", reason=Reason.UNAVAILABLE
        )
        yield ""  # pragma: no cover
