import json
from unittest.mock import Mock

import httpx
import pytest

from netra.audit import Reason
from netra.core.exceptions import ProviderUnavailableError
from netra.llm.base import ChatMessage, LLMRequest, ToolSpec
from netra.llm.contracts import Classification
from netra.llm.providers import (
    GeminiAdapter,
    OllamaAdapter,
    freeai_adapter,
    groq_adapter,
    kilo_adapter,
    llama_server_adapter,
    openrouter_adapter,
)
from netra.llm.providers.transport import validate_origin
from netra.llm.registry import (
    parse_gemini_models,
    parse_ollama_tags,
    parse_openai_models,
    parse_openrouter_models,
)


def _mock_transport(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    monkeypatch.setattr(
        "netra.llm.providers.transport._transport",
        Mock(return_value=httpx.MockTransport(handler)),  # type: ignore[arg-type]
    )


def test_registry_parsers_reject_paid_dynamic_and_non_free_models() -> None:
    openrouter_payload = {
        "data": [
            {
                "id": "openrouter/auto",
                "pricing": {"prompt": "-1", "completion": "-1"},
            },
            {
                "id": "vendor/paid-model:free",
                "pricing": {"prompt": "0", "completion": "0.000001"},
            },
            {
                "id": "vendor/missing-dim:free",
                "pricing": {"prompt": "0", "completion": "0", "request": "0.01"},
            },
            {
                "id": "vendor/underflow:free",
                "pricing": {"prompt": 0.0, "completion": "0"},
            },
            {
                "id": "vendor/override:free",
                "pricing": {"prompt": "0", "completion": "0", "overrides": {"peak": "0.1"}},
            },
            {
                "id": "vendor/no-suffix",
                "pricing": {"prompt": "0", "completion": "0"},
            },
            {
                "id": "nvidia/nemotron-3-ultra-550b-a55b:free",
                "context_length": 32768,
                "pricing": {
                    "prompt": "0",
                    "completion": "0",
                    "request": "0",
                    "image": "0",
                    "input_cache_read": "0",
                    "input_cache_write": "0",
                    "internal_reasoning": "0",
                    "other": "0",
                },
                "supported_parameters": ["response_format", "tools"],
            },
        ]
    }
    parsed = parse_openrouter_models(openrouter_payload)
    assert [m.model_id for m in parsed] == ["nvidia/nemotron-3-ultra-550b-a55b:free"]
    assert not parsed[0].terms.verified
    assert parsed[0].supports_structured_output and parsed[0].supports_tools

    ollama_models = parse_ollama_tags(
        {"models": [{"name": "qwen2.5:0.5b", "model": "qwen2.5:0.5b"}, {"name": ""}]}
    )
    assert [m.model_id for m in ollama_models] == ["qwen2.5:0.5b"]
    assert not ollama_models[0].privacy_safe
    assert not ollama_models[0].terms.verified

    gemini_models = parse_gemini_models(
        {
            "models": [
                {
                    "name": "models/gemini-2.5-flash",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-2.5-pro",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {"name": "models/veo-2", "supportedGenerationMethods": ["predictLongRunning"]},
            ]
        }
    )
    assert [m.model_id for m in gemini_models] == ["gemini-2.5-flash"]

    kilo_models = parse_openai_models(
        {
            "data": [
                {"id": "anthropic/claude-sonnet-4.5", "active": True},
                {"id": "kilo-auto/free", "active": True},
                {"id": "vendor/model:free", "active": True},
            ]
        },
        provider="kilo",
        engine="kilo",
        require_free_suffix=True,
    )
    assert [m.model_id for m in kilo_models] == ["vendor/model:free"]


def test_transport_origin_validation_blocks_ssrf_and_userinfo() -> None:
    validate_origin("http://127.0.0.1:11434/api/chat", local_only=True)
    validate_origin("http://localhost:8080/v1/models", local_only=True)
    validate_origin("https://api.groq.com/openai/v1/chat/completions", local_only=False)
    for bad in (
        "http://192.168.1.10:11434/api/chat",
        "https://user:pass@api.groq.com/openai/v1/models",
        "https://generativelanguage.googleapis.com/v1beta/models?key=secret",
    ):
        with pytest.raises(ProviderUnavailableError):
            validate_origin(bad, local_only="11434" in bad)
    with pytest.raises(ProviderUnavailableError):
        validate_origin("https://evil.example/v1/models", local_only=False)


async def test_ollama_discovery_structured_completion_and_streaming(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5:0.5b"}]})
        body = json.loads(request.content)
        assert body["model"] == "qwen2.5:0.5b"
        if body["stream"]:
            ndjson = (
                json.dumps({"message": {"content": '{"intent":'}})
                + "\n"
                + json.dumps({"message": {"content": '"dns"}'}})
                + "\n"
            )
            return httpx.Response(200, content=ndjson.encode())
        assert "format" in body and "tools" not in body
        return httpx.Response(
            200,
            json={
                "message": {"role": "assistant", "content": '{"intent":"dns"}'},
                "prompt_eval_count": 12,
                "eval_count": 5,
            },
        )

    _mock_transport(monkeypatch, handler)
    adapter = OllamaAdapter()
    health = await adapter.health()
    assert health.available and health.discovered_models == ("qwen2.5:0.5b",)

    req = LLMRequest(
        messages=(ChatMessage(role="user", content="DNS failed"),),
        json_schema=Classification.model_json_schema(),
    )
    resp = await adapter.complete(req)
    assert resp.engine == "ollama"
    assert resp.parsed == {"intent": "dns"}
    assert resp.usage.total_tokens == 17

    chunks = [chunk async for chunk in adapter.stream(req)]
    assert "".join(chunks) == '{"intent":"dns"}'


async def test_openai_compatible_providers_contract_and_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-1234567890")
    monkeypatch.setenv("FREEAI_API_KEY", "freeai-test-1234567890")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "127.0.0.1" and request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "openai/gpt-oss-20b"}]})
        body = json.loads(request.content)
        if request.url.host == "openrouter.ai":
            assert body["provider"] == {"allow_fallbacks": False}
        if body.get("stream"):
            sse = 'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'
            return httpx.Response(200, content=sse.encode())
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"role": "assistant", "content": '{"intent":"connectivity"}'}}
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
            },
        )

    _mock_transport(monkeypatch, handler)
    req = LLMRequest(
        messages=(ChatMessage(role="user", content="Gateway unreachable"),),
        json_schema=Classification.model_json_schema(),
    )

    server = llama_server_adapter("http://127.0.0.1:8080")
    assert (await server.health()).available
    assert (await server.complete(req)).engine == "llama-server"

    groq = groq_adapter()
    groq_resp = await groq.complete(req)
    assert groq_resp.engine == "groq" and groq_resp.usage.total_tokens == 14
    assert [c async for c in groq.stream(req)] == ["ok"]

    or_adapter = openrouter_adapter()
    assert (await or_adapter.complete(req)).engine == "openrouter"
    with pytest.raises(ProviderUnavailableError) as paid_err:
        await or_adapter.complete(req, model_id="openai/gpt-4o")
    assert paid_err.value.reason == Reason.PAID

    assert (await freeai_adapter().complete(req)).engine == "freeai"
    with pytest.raises(ProviderUnavailableError):
        await kilo_adapter().complete(req)


async def test_gemini_adapter_contract_redirects_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaTestKey1234567890")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == "AIzaTestKey1234567890"
        assert "key=" not in str(request.url)
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": "models/gemini-2.5-flash",
                            "supportedGenerationMethods": ["generateContent"],
                        }
                    ]
                },
            )
        body = json.loads(request.content)
        if "tools" in body:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"functionCall": {"name": "check_dns", "args": {"q": "ok"}}}
                                ]
                            }
                        }
                    ]
                },
            )
        assert body["generationConfig"]["responseMimeType"] == "application/json"
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": '{"intent":"dns"}'}]}}],
                "usageMetadata": {
                    "promptTokenCount": 8,
                    "candidatesTokenCount": 3,
                    "totalTokenCount": 11,
                },
            },
        )

    _mock_transport(monkeypatch, handler)
    gemini = GeminiAdapter()
    assert (await gemini.health()).discovered_models == ("gemini-2.5-flash",)

    req = LLMRequest(
        messages=(
            ChatMessage(role="system", content="Classify"),
            ChatMessage(role="user", content="DNS timeout"),
        ),
        json_schema=Classification.model_json_schema(),
    )
    resp = await gemini.complete(req)
    assert (
        resp.engine == "gemini"
        and resp.parsed == {"intent": "dns"}
        and resp.usage.total_tokens == 11
    )

    tool_req = LLMRequest(
        messages=(ChatMessage(role="user", content="Run dns"),),
        tools=(
            ToolSpec(
                name="check_dns",
                description="DNS",
                parameters_schema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            ),
        ),
    )
    tool_resp = await gemini.complete(tool_req)
    assert tool_resp.tool_calls[0].name == "check_dns"

    def fail_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.invalid"})

    _mock_transport(monkeypatch, fail_redirect)
    with pytest.raises(ProviderUnavailableError) as err:
        await gemini.complete(req)
    assert err.value.reason == Reason.UNTRUSTED
    assert "AIza" not in str(err.value)


def test_missing_and_null_ancillary_fees_are_not_zero() -> None:
    fees = dict.fromkeys(
        (
            "prompt",
            "completion",
            "request",
            "image",
            "input_cache_read",
            "input_cache_write",
            "internal_reasoning",
            "other",
        ),
        "0",
    )
    for key in fees:
        missing = {k: v for k, v in fees.items() if k != key}
        for pricing in (missing, {**fees, key: None}, {**fees, key: "1e-9999"}):
            assert not parse_openrouter_models(
                {"data": [{"id": "vendor/test:free", "pricing": pricing}]}
            )
