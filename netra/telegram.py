"""Optional private, read-only Telegram summaries. No probe or inference commands."""

import asyncio
import json
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Final

import httpx

from netra.investigation import Stage
from netra.service import Service

_REVIEW_UNTIL: Final = datetime(2027, 3, 1, tzinfo=UTC)
_TIMEOUT: Final = 20


def _now() -> datetime:
    return datetime.now(UTC)


async def _post(
    transport: httpx.AsyncBaseTransport, token: str, user: int, offset: int, text: str | None = None
) -> list[dict[str, object]]:
    if _now() + timedelta(seconds=_TIMEOUT) >= _REVIEW_UNTIL:
        raise RuntimeError("Telegram review expired")
    if text is None:
        method = "getUpdates"
        body: dict[str, object] = {
            "offset": offset,
            "timeout": 10,
            "limit": 10,
            "allowed_updates": ["message"],
        }
    else:
        method = "sendMessage"
        body = {
            "chat_id": user,
            "text": text,
            "protect_content": True,
            "allow_paid_broadcast": False,
        }
    # A direct transport neither logs the token-bearing URL nor follows redirects.
    request = httpx.Request("POST", f"https://api.telegram.org/bot{token}/{method}", json=body)
    async with asyncio.timeout(_TIMEOUT):
        response = await transport.handle_async_request(request)
        try:
            if response.status_code != 200:
                raise RuntimeError("Telegram unavailable")
            data = bytearray()
            async for chunk in response.aiter_bytes():
                if len(data) + len(chunk) > 512_000:
                    raise ValueError("Oversized Telegram response")
                data.extend(chunk)
        finally:
            await response.aclose()
    result = json.loads(data)
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ValueError("Telegram request failed")
    value = result.get("result")
    if text is not None and isinstance(value, dict):
        await asyncio.sleep(1)
        return []
    if text is None and isinstance(value, list) and len(value) <= 10:
        return value
    raise ValueError("Unexpected response")


def _command(message: object, user: int, started: int) -> str | None:
    if not isinstance(message, dict):
        return None
    chat, sender = message.get("chat"), message.get("from")
    if not isinstance(chat, dict) or not isinstance(sender, dict):
        return None
    if chat.get("type") != "private" or sender.get("is_bot") is not False:
        return None
    if any(type(p.get("id")) is not int or p["id"] != user for p in (chat, sender)):
        return None
    if any(key in message for key in ("forward_origin", "via_bot", "sender_chat")):
        return None
    date, text = message.get("date"), message.get("text")
    if type(date) is not int or date < started or not isinstance(text, str):
        return None
    return text


def _counts(
    service: Service, since: datetime | None = None, until: datetime | None = None
) -> tuple[int, int]:
    total = incidents = 0
    for entry in service.store.recent(limit=30):
        if entry.stage != Stage.COMPLETED:
            continue
        if (since and entry.updated <= since) or (until and entry.updated > until):
            continue
        report = service.store.get(entry.id)
        if not report.observations.simulated:
            total += 1
            incidents += report.decision.severity in ("warning", "critical")
    return total, incidents


async def _poll(
    service: Service, transport: httpx.AsyncBaseTransport, token: str, user: int
) -> None:
    offset = 0
    started = int(_now().timestamp())
    alerts: datetime | None = None
    while True:
        for event in await _post(transport, token, user, offset):
            key = event.get("update_id")
            if type(key) is not int or key < offset:
                raise ValueError("Invalid update")
            offset = key + 1
            command = _command(event.get("message"), user, started)
            match command:
                case "/start":
                    reply = "NETRA /status /health /models /usage /incidents /report /alerts /stop"
                case "/status":
                    reply = "NETRA running. API budget $0.00."
                case "/health" | "/incidents" | "/report":
                    total, incidents = _counts(service)
                    reply = (
                        f"Latest 30 entries include {total} live reports and {incidents} alerts."
                    )
                case "/models":
                    reply = "Python and optional offline Qwen. No cloud models."
                case "/usage":
                    used = (await service.gateway.status())["local_attempts_today"]
                    reply = (
                        f"Local attempts today (UTC) {used}."
                        if type(used) is int
                        else "Local usage unavailable."
                    )
                case "/alerts":
                    alerts = _now()
                    reply = "New warning and critical report alerts enabled until /stop."
                case "/stop":
                    reply = "Telegram polling stopped."
                case _:
                    continue
            await _post(transport, token, user, offset, reply)
            if command == "/stop":
                return
        if alerts is not None:
            until = _now()
            _, count = _counts(service, alerts, until)
            if count:
                await _post(transport, token, user, offset, f"New NETRA incident reports {count}.")
            alerts = until


async def run_bot(service: Service) -> None:
    token = os.getenv("NETRA_TELEGRAM_TOKEN", "")
    user = os.getenv("NETRA_TELEGRAM_USER_ID", "")
    if not re.fullmatch(r"[1-9][0-9]{0,15}:[A-Za-z0-9_-]{20,100}", token) or not re.fullmatch(
        r"[1-9][0-9]{0,15}", user
    ):
        raise ValueError("Telegram requires a bot token and a positive private user ID")
    try:
        async with httpx.AsyncHTTPTransport(trust_env=False, retries=0) as transport:
            await _poll(service, transport, token, int(user))
    except Exception:
        # Transport errors can contain the full URL, and responses can include private data.
        raise RuntimeError(
            "Telegram stopped. Check configuration and free access review."
        ) from None
