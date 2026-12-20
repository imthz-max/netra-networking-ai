import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from netra.audit import Reason
from netra.config import Settings
from netra.core.exceptions import ProviderUnavailableError
from netra.llm.base import ChatMessage, LLMRequest
from netra.llm.contracts import Classification, Intent
from netra.llm.gateway import Gateway
from netra.llm.providers import OpenAICompatibleAdapter
from netra.llm.registry import hosted_free_terms
from netra.policy import Prices, Terms

NOW = datetime(2026, 12, 19, tzinfo=UTC)


def _mock_transport(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        Mock(return_value=httpx.MockTransport(handler)),  # type: ignore[arg-type]
    )


async def test_gateway_option_b_routing_fallback_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaTestKey1234567890")
    seen_hosts: list[str] = []
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        seen_prompts.append(request.content.decode())
        if request.url.host == "api.groq.com":
            return httpx.Response(429, json={"error": "rate limited"})
        if request.url.host == "generativelanguage.googleapis.com":
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": '{"intent":"dns"}'}]}}],
                    "usageMetadata": {
                        "promptTokenCount": 5,
                        "candidatesTokenCount": 2,
                        "totalTokenCount": 7,
                    },
                },
            )
        return httpx.Response(500)

    _mock_transport(monkeypatch, handler)
    settings = Settings.model_validate(
        {
            "providers": {
                "allow_hosted_free_tiers": True,
                "enabled_providers": ["python", "groq", "gemini"],
                "send_sanitized_context_to_hosted": False,
            }
        }
    )
    gw = Gateway(settings, data_dir=tmp_path, now=lambda: NOW)
    # Give Groq a higher evaluation score so it runs first, hits 429, and falls back.
    gw.record_evaluation_score("groq", "classification", 0.99)
    gw.record_evaluation_score("gemini", "classification", 0.80)

    route = await gw.classify("DNS lookup failed from 192.168.1.50")
    assert route.engine == "gemini" and route.intent == Intent.DNS
    assert seen_hosts == ["api.groq.com", "generativelanguage.googleapis.com"]
    assert "192.168.1.50" not in "".join(seen_prompts)
    assert "[REDACTED_IP]" in seen_prompts[-1]

    # Cached response returns without extra provider calls.
    cached = await gw.classify("DNS lookup failed from 192.168.1.50")
    assert cached.cached and cached.engine == "gemini"
    assert len(seen_hosts) == 2

    # Privacy-required requests skip hosted providers and fall back cleanly to Python/local.
    req_private = LLMRequest(
        messages=(ChatMessage(role="user", content="DNS check on 10.0.0.1"),),
        task_category="analysis",
        require_privacy=True,
    )
    private_resp = await gw.complete(req_private)
    assert private_resp.engine == "python" and private_resp.reason == Reason.POLICY
    assert len(seen_hosts) == 2


async def test_gateway_never_loops_and_falls_back_to_python_on_all_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503)

    _mock_transport(monkeypatch, handler)
    settings = Settings.model_validate(
        {
            "providers": {
                "allow_hosted_free_tiers": True,
                "enabled_providers": ["python", "groq"],
            }
        }
    )
    gw = Gateway(settings, data_dir=tmp_path, now=lambda: NOW)
    route = await gw.classify("Why is my internet slow?", use_cache=False)
    assert route.engine == "python" and route.intent == Intent.PERFORMANCE
    assert route.reason == Reason.UNAVAILABLE
    assert calls == 1

    # Circuit breaker keeps Groq out until backoff expires, so second call immediately uses Python.
    route2 = await gw.classify("Why is my internet slow?", use_cache=False)
    assert route2.engine == "python" and calls == 1


async def test_gateway_blocks_paid_or_expired_hosted_terms_and_emergency_stop(
    tmp_path: Path,
) -> None:
    settings = Settings.model_validate(
        {
            "providers": {
                "allow_hosted_free_tiers": True,
                "enabled_providers": ["python", "groq"],
            }
        }
    )
    gw = Gateway(settings, data_dir=tmp_path, now=lambda: NOW)
    bad_terms = hosted_free_terms(
        free_until=NOW - timedelta(seconds=1),
        verified_until=NOW + timedelta(days=1),
    )
    paid_adapter = OpenAICompatibleAdapter(
        provider="groq",
        engine="groq",
        base_url="https://api.groq.com/openai/v1",
        delivery="hosted",
        default_model="openai/gpt-oss-20b",
        terms=bad_terms,
    )
    paid_adapter.complete = AsyncMock(side_effect=AssertionError("Must not dispatch"))  # type: ignore[method-assign]
    gw.register_adapter(paid_adapter)

    res = await gw.classify("Check DNS", use_cache=False)
    assert res.engine == "python"

    # Also verify nonzero Decimal price cannot dispatch even with valid expiry.
    nonzero_terms = Terms(
        prices=Prices(
            input_token=Decimal("0"),
            output_token=Decimal("0.0001"),
            request=Decimal("0"),
            cache_read=Decimal("0"),
            cache_write=Decimal("0"),
            other=Decimal("0"),
        ),
        requires_card=False,
        paid_fallback=False,
        hard_stop=True,
        verified=True,
        delivery="hosted",
        verified_until=NOW + timedelta(days=1),
        free_until=NOW + timedelta(days=1),
    )
    gw.register_adapter(
        OpenAICompatibleAdapter(
            provider="groq",
            engine="groq",
            base_url="https://api.groq.com/openai/v1",
            delivery="hosted",
            default_model="openai/gpt-oss-20b",
            terms=nonzero_terms,
        )
    )
    health = await gw.provider_health()
    assert health["groq"].available is False and health["groq"].reason == Reason.PAID

    gw.policy.trip_emergency_stop()
    stopped = await gw.complete(
        LLMRequest(
            messages=(ChatMessage(role="user", content="DNS failure"),),
            json_schema=Classification.model_json_schema(),
        )
    )
    assert stopped.engine == "python" and stopped.reason == Reason.EMERGENCY_STOP
    assert (await gw.status())["emergency_stopped"] is True
    assert json.loads(stopped.content) == {"intent": "dns"}
    assert ProviderUnavailableError("x", reason=Reason.TIMEOUT).reason == Reason.TIMEOUT
