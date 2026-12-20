"""Google Gemini REST API adapter (/v1beta/models and :generateContent via x-goog-api-key)."""

import json
import os
import time
from collections.abc import AsyncIterator
from typing import Literal

from netra.audit import Reason
from netra.core.exceptions import ProviderUnavailableError
from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage, ToolCall
from netra.llm.contracts import Engine
from netra.llm.providers.transport import request_json
from netra.llm.registry import parse_gemini_models, unverified_terms
from netra.policy import Terms


def _strip_additional_properties(schema: object) -> object:
    if isinstance(schema, dict):
        return {
            k: _strip_additional_properties(v)
            for k, v in schema.items()
            if k != "additionalProperties"
        }
    if isinstance(schema, list):
        return [_strip_additional_properties(item) for item in schema]
    return schema


class GeminiAdapter:
    def __init__(
        self, *, default_model: str = "gemini-2.5-flash", terms: Terms | None = None
    ) -> None:
        self._base_url = "https://generativelanguage.googleapis.com/v1beta"
        self._default_model = default_model
        self._terms = terms or unverified_terms("hosted")

    @property
    def name(self) -> str:
        return "gemini"

    @property
    def engine(self) -> Engine:
        return "gemini"

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return "hosted"

    def terms(self) -> Terms:
        return self._terms

    def _headers(self) -> dict[str, str]:
        key = os.getenv("GEMINI_API_KEY", "").strip()
        if not key:
            raise ProviderUnavailableError("Missing Gemini API key", reason=Reason.UNAVAILABLE)
        return {"x-goog-api-key": key}

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider="gemini",
                engine="gemini",
                model_id=self._default_model,
                delivery="hosted",
                context_window=32768,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=False,
                privacy_safe=False,
                terms=self._terms,
                networking_quality=0.80,
                structured_reliability=0.88,
                tool_reliability=0.82,
            ),
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        payload = await request_json(
            "GET",
            f"{self._base_url}/models",
            local_only=False,
            headers=self._headers(),
            timeout_seconds=10,
        )
        return parse_gemini_models(payload)

    async def health(self) -> ProviderHealth:
        start = time.monotonic()
        try:
            discovered = await self.discover_models()
            return ProviderHealth(
                provider="gemini",
                available=bool(discovered),
                reason=None if discovered else Reason.UNAVAILABLE,
                latency_ms=round(1000 * (time.monotonic() - start), 3),
                discovered_models=tuple(m.model_id for m in discovered[:16]),
            )
        except ProviderUnavailableError as exc:
            return ProviderHealth(provider="gemini", available=False, reason=exc.reason)

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        chosen = model_id or request.model_id or self._default_model
        if "/" in chosen or ":" in chosen:
            raise ProviderUnavailableError("Invalid Gemini model ID", reason=Reason.POLICY)
        system_parts = [m.content for m in request.messages if m.role == "system"]
        contents = [
            {
                "role": "model" if m.role == "assistant" else "user",
                "parts": [{"text": m.content}],
            }
            for m in request.messages
            if m.role != "system"
        ]
        gen_config: dict[str, object] = {
            "temperature": request.temperature,
            "maxOutputTokens": request.max_tokens,
        }
        body: dict[str, object] = {"contents": contents, "generationConfig": gen_config}
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
        if request.tools:
            body["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "parameters": _strip_additional_properties(t.parameters_schema),
                        }
                        for t in request.tools
                    ]
                }
            ]
        elif request.json_schema is not None:
            gen_config["responseMimeType"] = "application/json"
            gen_config["responseSchema"] = _strip_additional_properties(request.json_schema)

        start = time.monotonic()
        payload = await request_json(
            "POST",
            f"{self._base_url}/models/{chosen}:generateContent",
            local_only=False,
            headers=self._headers(),
            payload=body,
            timeout_seconds=request.timeout_seconds,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("candidates"), list):
            raise ProviderUnavailableError(
                "Malformed Gemini response", reason=Reason.INVALID_OUTPUT
            )
        candidates = payload["candidates"]
        if not candidates or not isinstance(candidates[0], dict):
            raise ProviderUnavailableError("Empty Gemini candidates", reason=Reason.INVALID_OUTPUT)
        parts = (candidates[0].get("content") or {}).get("parts", [])
        texts: list[str] = []
        calls: list[ToolCall] = []
        if isinstance(parts, list):
            for part in parts:
                if not isinstance(part, dict):
                    continue
                if isinstance(part.get("text"), str):
                    texts.append(part["text"])
                fn_call = part.get("functionCall")
                if isinstance(fn_call, dict) and isinstance(fn_call.get("name"), str):
                    args = fn_call.get("args")
                    calls.append(
                        ToolCall(
                            name=fn_call["name"],
                            arguments=args if isinstance(args, dict) else {},
                        )
                    )
        content = "".join(texts)
        parsed: dict[str, object] | None = None
        if request.json_schema is not None and content:
            try:
                loaded = json.loads(content)
            except ValueError as exc:
                raise ProviderUnavailableError(
                    "Gemini JSON output invalid", reason=Reason.INVALID_OUTPUT
                ) from exc
            if not isinstance(loaded, dict):
                raise ProviderUnavailableError(
                    "Gemini JSON output must be an object", reason=Reason.INVALID_OUTPUT
                )
            parsed = loaded
        meta_raw = payload.get("usageMetadata")
        meta = meta_raw if isinstance(meta_raw, dict) else {}
        usage = TokenUsage(
            prompt_tokens=int(meta.get("promptTokenCount") or 0),
            completion_tokens=int(meta.get("candidatesTokenCount") or 0),
            total_tokens=int(meta.get("totalTokenCount") or 0),
        )
        return LLMResponse(
            provider="gemini",
            engine="gemini",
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
        response = await self.complete(request, model_id=model_id)
        yield response.content
