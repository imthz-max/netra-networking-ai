"""Adapter wrapping the isolated in-process llama.cpp GGUF classifier."""

import asyncio
import json
import time
from collections.abc import AsyncIterator
from typing import Literal

from netra.audit import Reason
from netra.core.exceptions import ProviderUnavailableError
from netra.llm import local
from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage
from netra.llm.contracts import Engine
from netra.llm.registry import local_terms
from netra.policy import Terms

MODEL_ID = "qwen2.5-0.5b-instruct-q4_k_m"


class LlamaLocalAdapter:
    def __init__(self, model_path: str | None, *, terms: Terms | None = None) -> None:
        self._path = model_path
        self._terms = terms or local_terms()

    @property
    def name(self) -> str:
        return "llama_cpp"

    @property
    def engine(self) -> Engine:
        return "qwen-local"

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return "local"

    def terms(self) -> Terms:
        return self._terms

    def models(self) -> tuple[ModelSpec, ...]:
        if not self._path:
            return ()
        return (
            ModelSpec(
                provider="llama_cpp",
                engine="qwen-local",
                model_id=MODEL_ID,
                delivery="local",
                context_window=local.CONTEXT,
                supports_structured_output=True,
                supports_tools=False,
                supports_streaming=False,
                privacy_safe=True,
                terms=self._terms,
                networking_quality=0.65,
                structured_reliability=0.85,
                tool_reliability=0.0,
            ),
        )

    async def health(self) -> ProviderHealth:
        if not self._path or not local.available(self._path):
            return ProviderHealth(provider="llama_cpp", available=False, reason=Reason.UNAVAILABLE)
        if not await asyncio.to_thread(local.verified_for_status, self._path):
            return ProviderHealth(provider=self.name, available=False, reason=Reason.UNTRUSTED)
        return ProviderHealth(
            provider="llama_cpp",
            available=True,
            discovered_models=(MODEL_ID,),
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        return self.models() if (await self.health()).available else ()

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        if not self._path or not local.available(self._path):
            raise ProviderUnavailableError("Local GGUF unavailable", reason=Reason.UNAVAILABLE)
        start = time.monotonic()
        raw = await local.generate(self._path, request.messages[-1].content)
        parsed_obj = json.loads(raw)
        if not isinstance(parsed_obj, dict):
            raise ProviderUnavailableError("Invalid local JSON", reason=Reason.INVALID_OUTPUT)
        return LLMResponse(
            provider="llama_cpp",
            engine="qwen-local",
            model_id=model_id or MODEL_ID,
            content=raw,
            parsed=parsed_obj,
            usage=TokenUsage(),
            latency_ms=round(1000 * (time.monotonic() - start), 3),
        )

    async def stream(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> AsyncIterator[str]:
        response = await self.complete(request, model_id=model_id)
        yield response.content
