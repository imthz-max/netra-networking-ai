"""Local Ollama HTTP adapter (/api/tags and /api/chat on loopback only)."""

import json
import os
import time
from collections.abc import AsyncIterator
from typing import Literal

from netra.audit import Reason
from netra.core.exceptions import ProviderUnavailableError
from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage, ToolCall
from netra.llm.contracts import Engine
from netra.llm.providers.transport import request_json, stream_lines
from netra.llm.registry import parse_ollama_tags, unverified_terms
from netra.policy import Terms


class OllamaAdapter:
    def __init__(
        self,
        base_url: str | None = None,
        *,
        default_model: str = "qwen2.5:0.5b",
    ) -> None:
        raw = base_url or os.getenv("OLLAMA_BASE_URL") or "http://127.0.0.1:11434"
        self._base_url = raw.rstrip("/")
        self._default_model = default_model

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
        return unverified_terms("local")

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider="ollama",
                engine="ollama",
                model_id=self._default_model,
                delivery="local",
                context_window=8192,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=True,
                privacy_safe=False,
                terms=unverified_terms("local"),
                networking_quality=0.70,
                structured_reliability=0.80,
                tool_reliability=0.75,
            ),
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        payload = await request_json(
            "GET", f"{self._base_url}/api/tags", local_only=True, timeout_seconds=5
        )
        return parse_ollama_tags(payload)

    async def health(self) -> ProviderHealth:
        start = time.monotonic()
        try:
            discovered = await self.discover_models()
            return ProviderHealth(
                provider="ollama",
                available=bool(discovered),
                reason=None if discovered else Reason.UNAVAILABLE,
                latency_ms=round(1000 * (time.monotonic() - start), 3),
                discovered_models=tuple(m.model_id for m in discovered),
            )
        except ProviderUnavailableError as exc:
            return ProviderHealth(provider="ollama", available=False, reason=exc.reason)

    def _build_body(self, request: LLMRequest, model_id: str, *, stream: bool) -> dict[str, object]:
        body: dict[str, object] = {
            "model": model_id,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": stream,
            "options": {"temperature": request.temperature, "num_predict": request.max_tokens},
        }
        # Ollama documentation warns against combining JSON schema format and tools together.
        if request.tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters_schema,
                    },
                }
                for t in request.tools
            ]
        elif request.json_schema is not None:
            body["format"] = request.json_schema
        return body

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        chosen = model_id or request.model_id or self._default_model
        start = time.monotonic()
        payload = await request_json(
            "POST",
            f"{self._base_url}/api/chat",
            local_only=True,
            payload=self._build_body(request, chosen, stream=False),
            timeout_seconds=request.timeout_seconds,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("message"), dict):
            raise ProviderUnavailableError("Malformed Ollama payload", reason=Reason.INVALID_OUTPUT)
        message = payload["message"]
        content = message.get("content") if isinstance(message.get("content"), str) else ""
        calls: list[ToolCall] = []
        raw_calls = message.get("tool_calls")
        if isinstance(raw_calls, list):
            for entry in raw_calls:
                fn = entry.get("function") if isinstance(entry, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                    args = fn.get("arguments")
                    calls.append(
                        ToolCall(
                            name=fn["name"],
                            arguments=args if isinstance(args, dict) else {},
                        )
                    )
        parsed: dict[str, object] | None = None
        if request.json_schema is not None and content:
            try:
                loaded = json.loads(content)
            except ValueError as exc:
                raise ProviderUnavailableError(
                    "Ollama output was not valid JSON", reason=Reason.INVALID_OUTPUT
                ) from exc
            if not isinstance(loaded, dict):
                raise ProviderUnavailableError(
                    "Ollama output was not a JSON object", reason=Reason.INVALID_OUTPUT
                )
            parsed = loaded
        prompt_tokens = int(payload.get("prompt_eval_count") or 0)
        completion_tokens = int(payload.get("eval_count") or 0)
        return LLMResponse(
            provider="ollama",
            engine="ollama",
            model_id=chosen,
            content=content,
            parsed=parsed,
            tool_calls=tuple(calls),
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
            latency_ms=round(1000 * (time.monotonic() - start), 3),
        )

    async def stream(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> AsyncIterator[str]:
        chosen = model_id or request.model_id or self._default_model
        async for line in stream_lines(
            f"{self._base_url}/api/chat",
            local_only=True,
            payload=self._build_body(request, chosen, stream=True),
            timeout_seconds=request.timeout_seconds,
        ):
            if not line:
                continue
            chunk = json.loads(line)
            msg = chunk.get("message") if isinstance(chunk, dict) else None
            if isinstance(msg, dict) and isinstance(msg.get("content"), str) and msg["content"]:
                yield msg["content"]
