"""Bounded in-memory response cache keyed by provider, model, schema, and messages."""

import hashlib
import json

from netra.llm.base import LLMRequest, LLMResponse


class ResponseCache:
    def __init__(self, maxsize: int = 128) -> None:
        self._maxsize = max(1, maxsize)
        self._entries: dict[bytes, LLMResponse] = {}

    @staticmethod
    def cache_key(provider: str, model_id: str, request: LLMRequest) -> bytes:
        material = json.dumps(
            {
                "provider": provider,
                "model_id": model_id,
                "task_category": request.task_category,
                "json_schema": request.json_schema,
                "tools": [tool.model_dump(mode="json") for tool in request.tools],
                "messages": [msg.model_dump(mode="json") for msg in request.messages],
                "temperature": request.temperature,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(material).digest()

    def get(self, provider: str, model_id: str, request: LLMRequest) -> LLMResponse | None:
        key = self.cache_key(provider, model_id, request)
        hit = self._entries.get(key)
        if hit is None:
            return None
        return hit.model_copy(update={"cached": True})

    def put(self, provider: str, model_id: str, request: LLMRequest, response: LLMResponse) -> None:
        key = self.cache_key(provider, model_id, request)
        if key not in self._entries and len(self._entries) >= self._maxsize:
            self._entries.pop(next(iter(self._entries)))
        self._entries[key] = response
