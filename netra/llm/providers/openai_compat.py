"""Shared OpenAI-compatible adapter for llama-server, Groq, OpenRouter, Kilo, and FreeAI."""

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
from netra.llm.registry import (
    hosted_free_terms,
    local_terms,
    parse_openai_models,
    parse_openrouter_models,
)
from netra.policy import Terms


class OpenAICompatibleAdapter:
    def __init__(
        self,
        *,
        provider: str,
        engine: Engine,
        base_url: str,
        delivery: Literal["local", "hosted"],
        default_model: str,
        api_key_env: str | None = None,
        require_free_suffix: bool = False,
        disable_openrouter_fallbacks: bool = False,
        terms: Terms | None = None,
    ) -> None:
        self._provider = provider
        self._engine = engine
        self._base_url = base_url.rstrip("/")
        self._delivery: Literal["local", "hosted"] = delivery
        self._default_model = default_model
        self._api_key_env = api_key_env
        self._require_free_suffix = require_free_suffix
        self._disable_openrouter_fallbacks = disable_openrouter_fallbacks
        self._terms = terms or (local_terms() if delivery == "local" else hosted_free_terms())

    @property
    def name(self) -> str:
        return self._provider

    @property
    def engine(self) -> Engine:
        return self._engine

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return self._delivery

    @property
    def _local_only(self) -> bool:
        return self._delivery == "local"

    def terms(self) -> Terms:
        return self._terms

    def _headers(self) -> dict[str, str]:
        if self._api_key_env is None:
            return {}
        token = os.getenv(self._api_key_env, "").strip()
        if not token:
            raise ProviderUnavailableError("Missing provider credential", reason=Reason.UNAVAILABLE)
        return {"Authorization": f"Bearer {token}"}

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider=self._provider,
                engine=self._engine,
                model_id=self._default_model,
                delivery=self._delivery,
                context_window=8192,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=True,
                privacy_safe=self._local_only,
                terms=self._terms,
                networking_quality=0.75 if self._delivery == "hosted" else 0.70,
                structured_reliability=0.80,
                tool_reliability=0.75,
            ),
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        headers = self._headers() if self._api_key_env else {}
        models_path = "/v1/models" if self._provider == "llama_cpp_server" else "/models"
        payload = await request_json(
            "GET",
            f"{self._base_url}{models_path}",
            local_only=self._local_only,
            headers=headers,
            timeout_seconds=10,
        )
        if self._provider == "openrouter":
            return parse_openrouter_models(payload)
        return parse_openai_models(
            payload,
            provider=self._provider,
            engine=self._engine,
            delivery=self._delivery,
            require_free_suffix=self._require_free_suffix,
        )

    async def health(self) -> ProviderHealth:
        start = time.monotonic()
        try:
            if self._provider == "llama_cpp_server":
                root = self._base_url.removesuffix("/v1")
                health_payload = await request_json(
                    "GET", f"{root}/health", local_only=True, timeout_seconds=5
                )
                ready = isinstance(health_payload, dict) and health_payload.get("status") == "ok"
                return ProviderHealth(
                    provider=self._provider,
                    available=ready,
                    reason=None if ready else Reason.UNAVAILABLE,
                    latency_ms=round(1000 * (time.monotonic() - start), 3),
                )
            discovered = await self.discover_models()
            return ProviderHealth(
                provider=self._provider,
                available=bool(discovered),
                reason=None if discovered else Reason.UNAVAILABLE,
                latency_ms=round(1000 * (time.monotonic() - start), 3),
                discovered_models=tuple(m.model_id for m in discovered[:16]),
            )
        except ProviderUnavailableError as exc:
            return ProviderHealth(provider=self._provider, available=False, reason=exc.reason)

    def _build_body(self, request: LLMRequest, model_id: str, *, stream: bool) -> dict[str, object]:
        if self._require_free_suffix and not model_id.endswith(":free"):
            raise ProviderUnavailableError(
                "Hosted candidate requires verified :free suffix", reason=Reason.PAID
            )
        body: dict[str, object] = {
            "model": model_id,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "stream": stream,
        }
        if self._disable_openrouter_fallbacks:
            body["provider"] = {"allow_fallbacks": False}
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
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "netra_response",
                    "strict": True,
                    "schema": request.json_schema,
                },
            }
        return body

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        chosen = model_id or request.model_id or self._default_model
        headers = self._headers()
        start = time.monotonic()
        chat_path = (
            "/v1/chat/completions" if self._provider == "llama_cpp_server" else "/chat/completions"
        )
        payload = await request_json(
            "POST",
            f"{self._base_url}{chat_path}",
            local_only=self._local_only,
            headers=headers,
            payload=self._build_body(request, chosen, stream=False),
            timeout_seconds=request.timeout_seconds,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("choices"), list):
            raise ProviderUnavailableError(
                "Malformed provider completion", reason=Reason.INVALID_OUTPUT
            )
        choices = payload["choices"]
        if (
            not choices
            or not isinstance(choices[0], dict)
            or not isinstance(choices[0].get("message"), dict)
        ):
            raise ProviderUnavailableError(
                "Missing completion message", reason=Reason.INVALID_OUTPUT
            )
        message = choices[0]["message"]
        content = message.get("content") if isinstance(message.get("content"), str) else ""
        calls: list[ToolCall] = []
        raw_calls = message.get("tool_calls")
        if isinstance(raw_calls, list):
            for entry in raw_calls:
                fn = entry.get("function") if isinstance(entry, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                    raw_args = fn.get("arguments")
                    parsed_args: dict[str, object] = {}
                    if isinstance(raw_args, dict):
                        parsed_args = raw_args
                    elif isinstance(raw_args, str) and raw_args.strip():
                        try:
                            loaded_args = json.loads(raw_args)
                        except ValueError as exc:
                            raise ProviderUnavailableError(
                                "Invalid tool call JSON", reason=Reason.INVALID_OUTPUT
                            ) from exc
                        if isinstance(loaded_args, dict):
                            parsed_args = loaded_args
                    calls.append(ToolCall(name=fn["name"], arguments=parsed_args))
        parsed: dict[str, object] | None = None
        if request.json_schema is not None and content:
            try:
                loaded = json.loads(content)
            except ValueError as exc:
                raise ProviderUnavailableError(
                    "Model output was not valid JSON", reason=Reason.INVALID_OUTPUT
                ) from exc
            if not isinstance(loaded, dict):
                raise ProviderUnavailableError(
                    "Model output was not a JSON object", reason=Reason.INVALID_OUTPUT
                )
            parsed = loaded
        usage_raw = payload.get("usage")
        usage_map = usage_raw if isinstance(usage_raw, dict) else {}
        usage = TokenUsage(
            prompt_tokens=int(usage_map.get("prompt_tokens") or 0),
            completion_tokens=int(usage_map.get("completion_tokens") or 0),
            total_tokens=int(usage_map.get("total_tokens") or 0),
        )
        return LLMResponse(
            provider=self._provider,
            engine=self._engine,
            model_id=chosen,
            content=content,
            parsed=parsed,
            tool_calls=tuple(calls),
            usage=usage,
            latency_ms=round(1000 * (time.monotonic() - start), 3),
        )

    async def stream(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> AsyncIterator[str]:
        chosen = model_id or request.model_id or self._default_model
        headers = self._headers()
        chat_path = (
            "/v1/chat/completions" if self._provider == "llama_cpp_server" else "/chat/completions"
        )
        async for line in stream_lines(
            f"{self._base_url}{chat_path}",
            local_only=self._local_only,
            headers=headers,
            payload=self._build_body(request, chosen, stream=True),
            timeout_seconds=request.timeout_seconds,
        ):
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                return
            chunk = json.loads(data)
            choices = chunk.get("choices") if isinstance(chunk, dict) else None
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                delta = choices[0].get("delta")
                if (
                    isinstance(delta, dict)
                    and isinstance(delta.get("content"), str)
                    and delta["content"]
                ):
                    yield delta["content"]


def llama_server_adapter(base_url: str | None = None) -> OpenAICompatibleAdapter:
    endpoint = base_url or os.getenv("LLAMACPP_BASE_URL") or "http://127.0.0.1:8080"
    return OpenAICompatibleAdapter(
        provider="llama_cpp_server",
        engine="llama-server",
        base_url=endpoint,
        delivery="local",
        default_model="local-gguf",
    )


def groq_adapter() -> OpenAICompatibleAdapter:
    return OpenAICompatibleAdapter(
        provider="groq",
        engine="groq",
        base_url="https://api.groq.com/openai/v1",
        delivery="hosted",
        default_model="openai/gpt-oss-20b",
        api_key_env="GROQ_API_KEY",
    )


def openrouter_adapter() -> OpenAICompatibleAdapter:
    return OpenAICompatibleAdapter(
        provider="openrouter",
        engine="openrouter",
        base_url="https://openrouter.ai/api/v1",
        delivery="hosted",
        default_model="nvidia/nemotron-3-ultra-550b-a55b:free",
        api_key_env="OPENROUTER_API_KEY",
        require_free_suffix=True,
        disable_openrouter_fallbacks=True,
    )


def kilo_adapter() -> OpenAICompatibleAdapter:
    return OpenAICompatibleAdapter(
        provider="kilo",
        engine="kilo",
        base_url="https://api.kilo.ai/api/gateway",
        delivery="hosted",
        default_model="kilo-auto/free",
        api_key_env="KILO_API_KEY",
        require_free_suffix=True,
    )


def freeai_adapter() -> OpenAICompatibleAdapter:
    return OpenAICompatibleAdapter(
        provider="freeai",
        engine="freeai",
        base_url="https://www.freeai.com/api/v1",
        delivery="hosted",
        default_model="auto/chat:free",
        api_key_env="FREEAI_API_KEY",
        require_free_suffix=True,
    )
