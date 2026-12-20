import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import cast
from unittest.mock import AsyncMock, Mock, call

import httpx
import pytest

from netra import telegram
from netra.investigation import Stage
from netra.service import Service

TOKEN = "123:" + "fake" * 8
NOW = datetime(2026, 12, 14, tzinfo=UTC)


def event(key: int, text: str, **overrides: object) -> dict[str, object]:
    return {
        "update_id": key,
        "message": {
            "date": int(NOW.timestamp()),
            "chat": {"type": "private", "id": 1},
            "from": {"id": 1, "is_bot": False},
            "text": text,
            **overrides,
        },
    }


def ok(result: object) -> httpx.Response:
    return httpx.Response(200, json={"ok": True, "result": result})


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Mock:
    handler = Mock()
    transport = Mock(return_value=httpx.MockTransport(handler))
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", transport)
    monkeypatch.setenv("NETRA_TELEGRAM_TOKEN", TOKEN)
    monkeypatch.setenv("NETRA_TELEGRAM_USER_ID", "1")
    monkeypatch.setenv("HTTPS_PROXY", "https://forbidden.invalid")
    monkeypatch.setattr(telegram, "_now", lambda: NOW)
    monkeypatch.setattr(asyncio, "sleep", AsyncMock())
    return handler


async def test_only_private_read_only_replies(api: Mock, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    ignored = [
        event(1, "/start", chat={"id": 1, "type": "group"}),
        event(2, "/start", chat={"id": 2, "type": "private"}),
        event(3, "/start", **{"from": {"id": 2, "is_bot": False}}),
        event(4, "/start", **{"from": {"id": 1, "is_bot": True}}),
        event(5, "/start", **{"from": {"id": True, "is_bot": False}}),
        event(6, "/start", forward_origin={}),
        event(7, "/start", date=0),
        event(8, "/investigate secret"),
        event(9, "/report secret"),
    ]
    commands = [
        "/start",
        "/status",
        "/health",
        "/models",
        "/usage",
        "/incidents",
        "/report",
        "/stop",
    ]
    api.side_effect = [
        ok(ignored),
        ok([event(i, cmd) for i, cmd in enumerate(commands, 10)]),
        *(ok({}) for _ in commands),
    ]
    service = Mock(spec=Service)
    service.store = Mock()
    service.store.recent.return_value = []
    service.gateway = Mock(status=AsyncMock(return_value={"local_attempts_today": 4}))
    await telegram.run_bot(service)
    service.investigate.assert_not_called()
    transport = cast(Mock, httpx.AsyncHTTPTransport)
    transport.assert_called_once_with(trust_env=False, retries=0)
    sleep = cast(AsyncMock, asyncio.sleep)
    assert sleep.await_args_list == [call(1)] * len(commands)
    assert api.call_count == 2 + len(commands)
    for i, (args, _) in enumerate(api.call_args_list):
        request = args[0]
        method = "getUpdates" if i < 2 else "sendMessage"
        assert request.method == "POST"
        assert str(request.url) == f"https://api.telegram.org/bot{TOKEN}/{method}"
        body = json.loads(request.content)
        if method == "sendMessage":
            assert set(body) == {"chat_id", "text", "protect_content", "allow_paid_broadcast"}
            assert body["chat_id"] == 1 and body["protect_content"] is True
            assert body["allow_paid_broadcast"] is False
            assert "secret" not in body["text"]
        else:
            assert body["offset"] == (0 if i == 0 else 10)
            assert body["allowed_updates"] == ["message"]
    assert TOKEN not in caplog.text


@pytest.mark.parametrize("status", [200, 301, 429, 500])
async def test_errors_stop_without_retries_or_disclosure(api: Mock, status: int) -> None:
    api.return_value = httpx.Response(
        status, json={"ok": False, "description": TOKEN}, headers={"location": "https://invalid"}
    )
    with pytest.raises(RuntimeError) as error:
        await telegram.run_bot(Mock(spec=Service))
    assert TOKEN not in str(error.value)
    api.assert_called_once()


@pytest.mark.parametrize("token,user", [("", "1"), (TOKEN + "/bad", "1"), (TOKEN, "-1")])
async def test_invalid_config_no_calls(
    api: Mock, monkeypatch: pytest.MonkeyPatch, token: str, user: str
) -> None:
    monkeypatch.setenv("NETRA_TELEGRAM_TOKEN", token)
    monkeypatch.setenv("NETRA_TELEGRAM_USER_ID", user)
    with pytest.raises(ValueError):
        await telegram.run_bot(Mock(spec=Service))
    api.assert_not_called()


async def test_expiry_rechecked_before_reply(api: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    api.return_value = ok([event(1, "/status")])
    cutoff = datetime(2027, 3, 1, tzinfo=UTC)
    clock = Mock(side_effect=[NOW, NOW, cutoff - timedelta(seconds=20)])
    monkeypatch.setattr(telegram, "_now", clock)
    with pytest.raises(RuntimeError):
        await telegram.run_bot(Mock(spec=Service))
    api.assert_called_once()


async def test_alerts_only_count_new_real_warnings_once(
    api: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    later = NOW + timedelta(seconds=10)
    monkeypatch.setattr(telegram, "_now", Mock(side_effect=[NOW, NOW, NOW] + [later] * 10))
    api.side_effect = [
        ok([event(1, "/alerts")]),
        ok({}),
        ok({}),
        ok([]),
        ok([event(2, "/stop")]),
        ok({}),
    ]
    service = Mock(spec=Service)
    service.store = Mock()
    service.store.recent.return_value = [
        Mock(id=i, updated=NOW if i == 0 else later, stage=Stage.COMPLETED) for i in range(4)
    ]
    reports = [
        Mock(observations=Mock(simulated=sim), decision=Mock(severity=severity))
        for sim, severity in [(False, "warning"), (True, "critical"), (False, "info")]
    ]
    service.store.get.side_effect = reports
    await telegram.run_bot(service)
    assert service.store.get.call_count == 3
    assert api.call_count == 6
    assert (
        json.loads(api.call_args_list[2].args[0].content)["text"] == "New NETRA incident reports 1."
    )
