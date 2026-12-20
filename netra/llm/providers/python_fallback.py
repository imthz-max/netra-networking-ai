"""Deterministic Python classification and zero-dependency fallback provider."""

import json
import re
import time
from collections.abc import AsyncIterator
from typing import Literal

from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage
from netra.llm.contracts import Engine, Intent
from netra.llm.registry import local_terms
from netra.policy import Terms

_PATTERNS = (
    (Intent.SECURITY, r"suspicious|unauthori[sz]ed|unexpected|unknown device|intrusion|security"),
    (Intent.DNS, r"dns|resolv\w*|name lookup|domain name|nameserver|hostnames?"),
    (Intent.PERFORMANCE, r"slow\w*|lag\w*|latency|jitter|packet loss|speed|delays?|dropp\w*"),
    (Intent.TRAFFIC, r"traffic|bandwidth|throughput|bytes|utili[sz]ation|data usage"),
    (Intent.DISCOVERY, r"devices?|topology|inventory|interfaces?|neighbou?rs?|who is connected"),
    (
        Intent.CONNECTIVITY,
        r"reach\w*|unreachable|gateways?|router|internet|offline|connect\w*|"
        r"routing|ping|outage|unavailable|disconnected|tcp|tim\w* out",
    ),
    (Intent.OVERVIEW, r"status|health|overview|summary|diagnos\w*|network|wi-?fi"),
)


def classify_locally(prompt: str) -> Intent:
    for intent, keywords in _PATTERNS:
        if re.search(rf"\b(?:{keywords})\b", prompt, flags=re.IGNORECASE):
            return intent
    return Intent.UNKNOWN


class PythonFallbackAdapter:
    @property
    def name(self) -> str:
        return "python"

    @property
    def engine(self) -> Engine:
        return "python"

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return "local"

    def terms(self) -> Terms:
        return local_terms()

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider="python",
                engine="python",
                model_id="deterministic-rules-v1",
                delivery="local",
                context_window=8192,
                supports_structured_output=True,
                supports_tools=False,
                supports_streaming=False,
                privacy_safe=True,
                terms=local_terms(),
                networking_quality=0.60,
                structured_reliability=1.0,
                tool_reliability=0.0,
            ),
        )

    async def health(self) -> ProviderHealth:
        return ProviderHealth(
            provider="python",
            available=True,
            latency_ms=0.0,
            discovered_models=("deterministic-rules-v1",),
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        return self.models()

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        start = time.monotonic()
        prompt = request.messages[-1].content
        intent = classify_locally(prompt)
        payload: dict[str, object] = {"intent": intent.value}
        content = json.dumps(payload)
        return LLMResponse(
            provider="python",
            engine="python",
            model_id=model_id or "deterministic-rules-v1",
            content=content,
            parsed=payload,
            usage=TokenUsage(),
            latency_ms=round(1000 * (time.monotonic() - start), 3),
        )

    async def stream(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> AsyncIterator[str]:
        response = await self.complete(request, model_id=model_id)
        yield response.content
