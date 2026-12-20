import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from netra.audit import Reason
from netra.config import Settings
from netra.core.exceptions import ProviderUnavailableError
from netra.evaluation.runner import evaluate_capabilities
from netra.llm.base import ChatMessage, LLMRequest
from netra.llm.contracts import Classification, Intent
from netra.llm.gateway import Gateway
from netra.llm.providers import OllamaAdapter, OpenAICompatibleAdapter
from netra.llm.providers.synthetic import SyntheticAdapter
from netra.llm.registry import local_terms, zero_prices
from netra.policy import Prices, Terms

NOW = datetime(2026, 12, 19, tzinfo=UTC)


async def test_opt_in_keys_and_catalogs_cannot_enable_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("GROQ", "GEMINI", "OPENROUTER", "FREEAI", "KILO"):
        monkeypatch.setenv(f"{key}_API_KEY", "test-only")
    transport = Mock(side_effect=AssertionError("No HTTP even on discovery or benchmarks"))
    monkeypatch.setattr("netra.llm.providers.transport._transport", transport)
    settings = Settings.model_validate(
        {
            "providers": {
                "allow_hosted_free_tiers": True,
                "enabled_providers": [
                    "python",
                    "llama_cpp",
                    "ollama",
                    "groq",
                    "gemini",
                    "openrouter",
                    "freeai",
                    "kilo",
                ],
                "local_endpoint_url": "http://127.0.0.1:11434",
            }
        }
    )
    gw = Gateway(settings, data_dir=tmp_path, now=lambda: NOW)
    gw.record_evaluation_score("groq", "classification", 1.0)
    assert (await gw.status())["hosted_inference"] is False
    assert set(await gw.discover_models()) == {"python"}
    health = await gw.provider_health()
    assert {k for k, v in health.items() if v.available} == {"python"}
    assert health["groq"].reason == health["ollama"].reason == Reason.UNTRUSTED
    assert (await gw.classify("DNS lookup failed from 192.168.1.50")).engine == "python"
    for private in (True, False):
        result = await gw.complete(
            LLMRequest(
                messages=(ChatMessage(role="user", content="DNS failure"),),
                task_category="analysis",
                require_privacy=private,
            )
        )
        assert result.engine == "python"
    await evaluate_capabilities(gw, held_out=True)
    transport.assert_not_called()


async def test_self_attested_local_adapter_cannot_run(tmp_path: Path) -> None:
    settings = Settings.model_validate({"providers": {"enabled_providers": ["ollama"]}})
    gw = Gateway(settings, data_dir=tmp_path)
    adapter = OpenAICompatibleAdapter(
        provider="ollama",
        engine="ollama",
        delivery="local",
        base_url="http://127.0.0.1:11434",
        default_model="unknown:free",
        terms=local_terms(),
    )
    adapter.complete = AsyncMock(side_effect=AssertionError("unverified"))  # type: ignore[method-assign]
    gw.register_adapter(adapter)
    assert (await gw.provider_health())["ollama"].reason == Reason.UNTRUSTED
    assert (await gw.classify("Check DNS")).engine == "python"


async def test_direct_http_transport_is_closed_even_for_streams() -> None:
    req = LLMRequest(messages=(ChatMessage(role="user", content="Check DNS"),))
    adapter = OllamaAdapter()
    for call in (adapter.complete(req), adapter.discover_models()):
        with pytest.raises(ProviderUnavailableError) as error:
            await call
        assert error.value.reason == Reason.UNTRUSTED
    with pytest.raises(ProviderUnavailableError):
        await anext(adapter.stream(req))


async def test_gateway_never_loops_and_falls_back_to_python_on_all_failures(tmp_path: Path) -> None:
    settings = Settings.model_validate({"providers": {"enabled_providers": ["python", "ollama"]}})
    gw = Gateway(settings, data_dir=tmp_path, now=lambda: NOW)
    adapter = SyntheticAdapter("outage")
    calls = AsyncMock(wraps=adapter.complete)
    adapter.complete = calls  # type: ignore[method-assign]
    gw.register_adapter(adapter)
    for _ in range(2):
        route = await gw.classify("Why is my internet slow?", use_cache=False)
        assert route.engine == "python" and route.intent == Intent.PERFORMANCE
        assert route.reason == Reason.UNAVAILABLE
    calls.assert_awaited_once()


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
    bad_terms = Terms(
        prices=zero_prices(),
        verified=True,
        hard_stop=True,
        delivery="hosted",
        requires_card=False,
        paid_fallback=False,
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
            image=Decimal(0),
            internal_reasoning=Decimal(0),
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


@pytest.mark.parametrize("risk", ["paid", "expires_during_reservation", "wrong_engine"])
async def test_model_terms_checked_independently_of_provider(
    tmp_path: Path, risk: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = NOW
    gw = Gateway(
        Settings.model_validate({"providers": {"enabled_providers": ["ollama"]}}),
        data_dir=tmp_path,
        now=lambda: now,
    )
    adapter = SyntheticAdapter("outage")
    spec = adapter.models()[0]
    if risk == "paid":
        prices = zero_prices().model_copy(update={"image": Decimal("1e-200")})
        spec = spec.model_copy(update={"terms": spec.terms.model_copy(update={"prices": prices})})
    elif risk == "wrong_engine":
        spec = spec.model_copy(update={"engine": "groq"})
    else:
        expiry = NOW + timedelta(seconds=21)
        spec = spec.model_copy(
            update={"terms": spec.terms.model_copy(update={"free_until": expiry})}
        )

    async def reserve(*args: object) -> bool:
        nonlocal now
        assert risk == "expires_during_reservation"
        now += timedelta(seconds=1)
        return True

    monkeypatch.setattr(gw._quota_manager, "reserve", reserve)
    monkeypatch.setattr(adapter, "models", lambda: (spec,))
    monkeypatch.setattr(
        adapter, "complete", AsyncMock(side_effect=AssertionError("must not dispatch"))
    )
    gw.register_adapter(adapter)
    result = await gw.complete(
        LLMRequest(messages=(ChatMessage(role="user", content="Check DNS"),))
    )
    assert result.engine == "python"
    if risk == "expires_during_reservation":
        assert result.reason == Reason.EXPIRED
