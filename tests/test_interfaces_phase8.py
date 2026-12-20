import json
import secrets
from collections.abc import MutableMapping
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from netra.__main__ import arguments, run
from netra.api import create_app
from netra.config import AlertPreferences, Settings
from netra.integrations.telegram import TelegramCommandRouter, format_incident_alert
from netra.llm.contracts import Intent
from netra.monitoring.correlation import CorrelatedIncident
from netra.schemas import Severity
from netra.service import Service
from netra.simulations import Scenario

API = "/api/v1"
TOKEN = secrets.token_urlsafe(32)
AUTH = {"Authorization": f"Bearer {TOKEN}"}


async def test_phase8_18_endpoints_sse_and_websocket(tmp_path: Path) -> None:
    settings = Settings.model_validate(
        {
            "targets": {
                "dns_name": "app.example.test",
                "service_ip": "10.0.0.10",
                "service_port": 443,
            }
        }
    )
    with closing(Service(settings, tmp_path)) as service:
        app = create_app(service, TOKEN)

        # WebSocket rejects unauthenticated handshake and accepts matching Bearer token.
        async def _ws_exchange(
            headers: list[tuple[bytes, bytes]],
        ) -> list[MutableMapping[str, Any]]:
            sent: list[MutableMapping[str, Any]] = []
            messages: list[MutableMapping[str, Any]] = [
                {"type": "websocket.connect"},
                {"type": "websocket.disconnect"},
            ]
            idx = 0

            async def receive() -> MutableMapping[str, Any]:
                nonlocal idx
                if idx < len(messages):
                    msg = messages[idx]
                    idx += 1
                    return msg
                return {"type": "websocket.disconnect"}

            async def send(msg: MutableMapping[str, Any]) -> None:
                sent.append(msg)

            scope = {
                "type": "websocket",
                "asgi": {"version": "3.0"},
                "path": f"{API}/ws/events",
                "raw_path": f"{API}/ws/events".encode(),
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8765),
                "scheme": "ws",
            }
            await app(scope, receive, send)
            return sent

        unauth_sent = await _ws_exchange([(b"host", b"127.0.0.1:8765")])
        assert any(
            m.get("type") == "websocket.close" and m.get("code") == 1008 for m in unauth_sent
        )
        auth_sent = await _ws_exchange(
            [(b"host", b"127.0.0.1:8765"), (b"authorization", f"Bearer {TOKEN}".encode())]
        )
        assert any(m.get("type") == "websocket.accept" for m in auth_sent)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8765"
        ) as client:
            # Verify auth gate across all new Phase 8 GET routes.
            for route in (
                "providers/health",
                "models",
                "evaluations",
                "usage",
                "devices",
                "topology",
                "observations",
                "incidents",
                "anomalies",
                "investigations",
                "monitoring",
                "audit",
                "approvals",
                "events",
                "stream/events?once=true",
            ):
                assert (await client.get(f"{API}/{route}")).status_code == 401

            # Verify public dashboard bundle serves 6-page app without secret leaks.
            shell = await client.get("/")
            assert shell.status_code == 200
            js_assets = [
                line.split('src="')[1].split('"')[0]
                for line in shell.text.splitlines()
                if 'src="/static/' in line
            ]
            assert js_assets
            bundle = (await client.get(js_assets[0])).text
            for page_name in (
                "Overview",
                "Topology",
                "Investigations",
                "Agents",
                "Models",
                "Settings",
            ):
                assert page_name in bundle
            assert TOKEN not in bundle

            # Autonomous simulation populates 18-table DB (devices, topology, incidents, audit).
            sim_resp = await client.post(
                f"{API}/simulations/autonomous",
                headers=AUTH,
                json={"scenario": "dns_failure"},
            )
            assert sim_resp.status_code == 200
            sim_data = sim_resp.json()
            inv_id = sim_data["investigation_id"]
            assert sim_data["simulated"] is True
            assert sim_data["decision"]["incident_summary"]

            # Inspect investigation detail, evidence separation, report, topology, incidents.
            detail = (await client.get(f"{API}/investigations/{inv_id}", headers=AUTH)).json()
            assert detail["id"] == inv_id
            assert detail["resolved"] is None

            evidence = (
                await client.get(f"{API}/investigations/{inv_id}/evidence", headers=AUTH)
            ).json()
            assert len(evidence) >= 2

            report = (
                await client.get(f"{API}/investigations/{inv_id}/report", headers=AUTH)
            ).json()
            assert report["decision"]["incident_summary"]

            # Submit resolution feedback and verify episodic update.
            fb = await client.post(
                f"{API}/feedback/{inv_id}",
                headers=AUTH,
                json={"resolved": True, "confirmed_root_cause": "Resolver timeout"},
            )
            assert fb.status_code == 200 and fb.json() == {"resolved": True}
            detail_after = (await client.get(f"{API}/investigations/{inv_id}", headers=AUTH)).json()
            assert detail_after["resolved"] is True

            devices = (await client.get(f"{API}/devices", headers=AUTH)).json()
            assert len(devices) >= 1
            topo = (await client.get(f"{API}/topology", headers=AUTH)).json()
            assert len(topo["topology"]["devices"]) >= 1
            assert len((await client.get(f"{API}/incidents", headers=AUTH)).json()) >= 1
            assert len((await client.get(f"{API}/audit", headers=AUTH)).json()) >= 1

            # Provider health, models, evaluation, usage.
            assert "python" in (await client.get(f"{API}/providers/health", headers=AUTH)).json()
            assert (await client.post(f"{API}/evaluate", headers=AUTH, json={})).status_code == 200
            assert len((await client.get(f"{API}/evaluations", headers=AUTH)).json()) >= 1
            assert "providers" in (await client.get(f"{API}/models", headers=AUTH)).json()
            assert isinstance((await client.get(f"{API}/usage", headers=AUTH)).json(), list)

            # Approval lifecycle + emergency stop + monitoring control.
            created = await client.post(
                f"{API}/approvals",
                headers=AUTH,
                json={
                    "action": "nmap_discovery",
                    "risk_level": "restricted",
                    "target_scope": "192.168.1.0/24",
                },
            )
            assert created.status_code == 200
            app_id = created.json()["id"]
            assert len((await client.get(f"{API}/approvals", headers=AUTH)).json()) == 1
            decided = await client.post(
                f"{API}/approvals/{app_id}",
                headers=AUTH,
                json={"approved": True},
            )
            assert decided.status_code == 200 and decided.json()["status"] == "approved"
            assert (
                await client.post(
                    f"{API}/approvals/{app_id}", headers=AUTH, json={"approved": False}
                )
            ).status_code == 409

            assert (
                await client.post(f"{API}/emergency-stop", headers=AUTH, json={"active": True})
            ).json() == {"emergency_stopped": True}
            assert (await client.get(f"{API}/monitoring", headers=AUTH)).json()[
                "emergency_stopped"
            ] is True
            assert (
                await client.post(f"{API}/emergency-stop", headers=AUTH, json={"active": False})
            ).json() == {"emergency_stopped": False}

            assert (
                await client.post(
                    f"{API}/monitoring/control", headers=AUTH, json={"action": "pause"}
                )
            ).json()["paused"] is True

            # SSE stream returns formatted EventBus updates cleanly.
            sse = await client.get(f"{API}/stream/events?once=true", headers=AUTH)
            assert sse.status_code == 200
            assert "text/event-stream" in sse.headers["content-type"]
            assert "state.completed" in sse.text


async def test_phase8_cli_subcommands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "netra.toml"
    cfg.write_text("local_disable_at = 2000-01-01T00:00:00Z\n")

    await run(
        arguments().parse_args(["--config", str(cfg), "simulate", "--autonomous", "dns_failure"])
    )
    sim_out = json.loads(capsys.readouterr().out)
    inv_id = sim_out["investigation_id"]
    assert sim_out["simulated"] is True

    for sub in ("devices", "topology", "incidents", "providers", "audit", "migrate-db"):
        await run(arguments().parse_args(["--config", str(cfg), sub]))
        parsed = json.loads(capsys.readouterr().out)
        assert parsed is not None

    await run(arguments().parse_args(["--config", str(cfg), "feedback", inv_id, "resolved"]))
    assert "Feedback recorded" in capsys.readouterr().out


async def test_phase8_telegram_commands_and_alert_filtering(tmp_path: Path) -> None:
    now = datetime(2026, 12, 20, 0, 0, tzinfo=UTC)
    settings = Settings.model_validate(
        {"alerts": {"min_severity": "warning", "suppress_duplicates": True}}
    )
    with closing(Service(settings, tmp_path)) as service:
        res = await service.simulate_autonomous(scenario=Scenario.DNS_FAILURE)
        router = TelegramCommandRouter(
            service,
            authorized_user_id=42,
            allow_remote_investigate=False,
            started_at=int(now.timestamp()),
        )

        def make_ev(text: str, user_id: int = 42, chat_type: str = "private") -> dict[str, object]:
            return {
                "update_id": 1,
                "message": {
                    "date": int(now.timestamp()),
                    "chat": {"type": chat_type, "id": user_id},
                    "from": {"id": user_id, "is_bot": False},
                    "text": text,
                },
            }

        assert await router.handle_update(make_ev("/start", user_id=99)) is None
        assert await router.handle_update(make_ev("/start", chat_type="group")) is None

        for cmd in (
            "/start",
            "/status",
            "/health",
            "/devices",
            "/incidents",
            "/report",
            f"/report {res.investigation_id}",
            "/models",
            "/usage",
            "/alerts",
        ):
            reply = await router.handle_update(make_ev(cmd))
            assert reply is not None and "secret" not in reply.lower()

        blocked = await router.handle_update(make_ev("/investigate Check DNS"))
        assert blocked is not None and "disabled" in blocked.lower()

        # Severity filtering and duplicate suppression on alert dispatcher.
        suppressed_keys: set[str] = set()
        info_inc = CorrelatedIncident(
            cluster="general",
            title="Info noise",
            suggested_intent=Intent.OVERVIEW,
            severity=Severity.INFO,
            metrics=("dns_ms",),
            anomaly_ids=(uuid4(),),
            opened_at=now,
            last_seen_at=now,
        )
        warn_inc = info_inc.model_copy(
            update={"severity": Severity.WARNING, "title": "Gateway outage"}
        )
        prefs = AlertPreferences(min_severity="warning", suppress_duplicates=True)
        assert (
            format_incident_alert(info_inc, alerts=prefs, suppressed_keys=suppressed_keys) is None
        )
        first_msg = format_incident_alert(warn_inc, alerts=prefs, suppressed_keys=suppressed_keys)
        assert first_msg is not None and "Gateway outage" in first_msg
        assert (
            format_incident_alert(warn_inc, alerts=prefs, suppressed_keys=suppressed_keys) is None
        )

        # /stop emergency trips policy emergency stop cleanly.
        stop_reply = await router.handle_update(make_ev("/stop emergency"))
        assert stop_reply is not None and service.gateway.policy.emergency_stopped is True
