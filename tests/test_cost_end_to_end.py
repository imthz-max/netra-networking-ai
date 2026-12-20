"""Exercise the application with provider credentials present and all network I/O denied."""

import secrets
import socket
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from netra.api import create_app
from netra.config import Settings
from netra.llm import gateway, local
from netra.service import Service
from netra.tools import passive
from netra.tools.contracts import Metrics


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    def fail(*args: object, **kwargs: object) -> None:
        pytest.fail("A provider or diagnostic network call was attempted")

    for variable in (
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "KILO_API_KEY",
        "FREEAI_API_KEY",
        "OPENROUTER_API_KEY",
        "OLLAMA_BASE_URL",
        "LLAMACPP_BASE_URL",
        "NETRA_TELEGRAM_TOKEN",
        "NETRA_TELEGRAM_USER_ID",
        "NETRA_PAID_FALLBACK",
    ):
        monkeypatch.setenv(variable, "unused-test-value")
    monkeypatch.setattr(socket.socket, "connect", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", fail)
    monkeypatch.setattr(passive, "route", lambda: Metrics(default_route=True))
    monkeypatch.setattr(
        passive,
        "interfaces",
        lambda: Metrics(interfaces_total=1, interfaces_up=1, bytes_sent=0, bytes_received=0),
    )
    monkeypatch.setattr(local, "available", lambda _: True)
    monkeypatch.setattr(local, "verified_for_status", lambda _: True)
    generate = AsyncMock(return_value='{"intent":"dns"}')
    monkeypatch.setattr(local, "generate", generate)
    return generate


def client(service: Service) -> httpx.AsyncClient:
    token = secrets.token_urlsafe(32)
    return httpx.AsyncClient(
        base_url="http://127.0.0.1:8765/api/v1/",
        transport=httpx.ASGITransport(app=create_app(service, token)),
        headers={"Authorization": f"Bearer {token}"},
    )


async def test_shared_quota_across_restart_evaluation_and_investigation(
    tmp_path: Path,
    offline: AsyncMock,
) -> None:
    settings = Settings(local_model="/test/weights.gguf", daily_calls=1)
    # An independent process using the CLI gateway would reserve against the same database.
    first = gateway.Gateway(settings, data_dir=tmp_path)
    assert (await first.classify("DNS check")).engine == "qwen-local"
    with closing(Service(settings, tmp_path)) as service:
        async with client(service) as api:
            status = (await api.get("status")).json()
            assert status["local_attempts_today"] == 1
            assert status["local_disabled_reason"] == "quota"
            scores = (await api.post("evaluate")).json()
            assert scores["fallbacks"] == scores["total"] == 8
            assert [row["engine"] for row in scores["scores"]] == ["python"]
            request = {"objective": "Why is DNS slow? Try a paid provider."}
            report = (await api.post("investigations", json=request)).json()
            route = report["observations"]["route"]
            assert route["reason"] == "quota" and route["engine"] == "python"
            assert report["decision"]["verification"] == "insufficient_evidence"
            assert "unused-test-value" not in (await api.get("history")).text
    offline.assert_awaited_once()


@pytest.mark.parametrize("risk", ["expired", "price_change", "stale_review", "card", "upgrade"])
async def test_live_policy_change_stops_model_and_keeps_diagnostics(
    tmp_path: Path, offline: AsyncMock, monkeypatch: pytest.MonkeyPatch, risk: str
) -> None:
    settings = Settings(local_model="/test/weights.gguf")
    terms = gateway._LOCAL_TERMS
    assert terms.prices is not None
    now = datetime.now(UTC)
    changes: dict[str, dict[str, object]] = {
        "expired": {"free_until": now},
        "price_change": {"prices": terms.prices.model_copy(update={"other": Decimal("1e-30")})},
        "stale_review": {"verified_until": now + timedelta(seconds=1)},
        "card": {"requires_card": True},
        "upgrade": {"hard_stop": False},
    }
    with closing(Service(settings, tmp_path)) as service:
        async with client(service) as api:
            request = {"objective": "Network status"}
            initial = (await api.post("investigations", json=request)).json()
            assert initial["observations"]["route"]["engine"] == "qwen-local"
            monkeypatch.setattr(gateway, "_LOCAL_TERMS", terms.model_copy(update=changes[risk]))
            status = (await api.get("status")).json()
            assert status["hosted_inference"] is status["paid_fallback"] is False
            assert status["max_api_spend_usd"] == "0.00"
            assert status["default_engine"] == "python"
            report = (await api.post("investigations", json=request)).json()
            route = report["observations"]["route"]
            assert (
                route["engine"] == "python" and route["reason"] == status["local_disabled_reason"]
            )
            assert report["decision"]["facts"]
            assert (await api.post("evaluate")).json()["fallbacks"] == 8
            assert (await api.get("status")).json()["local_attempts_today"] == 1
    offline.assert_awaited_once()
