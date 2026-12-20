"""Expanded CLI module preserving all baseline commands plus Phase 8 operations."""

import argparse
import asyncio
import getpass
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from uuid import UUID

import uvicorn
from sqlalchemy.exc import SQLAlchemyError

from netra.api import create_app
from netra.audit import Event, audit, configure_audit
from netra.config import Settings
from netra.database import migrate_legacy_v2_store
from netra.evaluation import evaluate
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.monitor import monitor
from netra.service import Service
from netra.simulations import Scenario, Simulation
from netra.telegram import run_bot


def arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netra")
    parser.add_argument("--config", type=Path)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("status", help="Show model eligibility and the fixed cost policy")
    classify = commands.add_parser("classify", help="Classify a networking question locally")
    classify.add_argument("objective")
    benchmark = commands.add_parser("evaluate", help="Score the configured route on 8 cases")
    benchmark.add_argument("--held-out", action="store_true")
    diagnose = commands.add_parser("investigate", help="Gather and verify authorized evidence")
    diagnose.add_argument("objective")
    diagnose.add_argument("--autonomous", action="store_true", help="Use multi-agent orchestrator")
    commands.add_parser("shell", help="Start interactive read-only investigations")
    mon = commands.add_parser("monitor", help="Observe until Ctrl+C, with no model requests")
    mon.add_argument("--autonomous", action="store_true", help="Use Phase 7 persisted monitor")
    mon.add_argument("--ticks", type=int, default=0, help="Stop after N ticks (0 = continuous)")
    simulate = commands.add_parser("simulate", help="Run a synthetic investigation offline")
    simulate.add_argument("scenario", choices=list(Scenario))
    simulate.add_argument("--autonomous", action="store_true", help="Use multi-agent orchestrator")
    history = commands.add_parser("history", help="Search stored reports")
    history.add_argument("query", nargs="?", default="")
    lookup = commands.add_parser("report")
    lookup.add_argument("id", type=UUID)
    outcome = commands.add_parser("feedback")
    outcome.add_argument("id", type=UUID)
    outcome.add_argument("outcome", choices=["resolved", "unresolved"])
    commands.add_parser("devices", help="List persisted network devices")
    commands.add_parser("topology", help="Show persisted network topology JSON")
    commands.add_parser("incidents", help="List recorded incidents")
    commands.add_parser("providers", help="Check configured AI provider health and models")
    commands.add_parser("audit", help="Show recent code-only audit events")
    commands.add_parser("migrate-db", help="Import baseline v2 history.sqlite3 into netra.sqlite3")
    commands.add_parser("serve", help="Run the local dashboard and authenticated API")
    commands.add_parser("telegram", help="Opt in to private Telegram status commands")
    return parser


async def run_service(args: argparse.Namespace, app: Service) -> None:
    match args.command:
        case "investigate":
            if getattr(args, "autonomous", False):
                auto_res = await app.investigate_autonomous(args.objective)
                print(
                    json.dumps(
                        {
                            "investigation_id": str(auto_res.investigation_id),
                            "state": auto_res.state.value,
                            "intent": auto_res.route.intent.value,
                            "decision": (
                                auto_res.decision.model_dump(mode="json")
                                if auto_res.decision
                                else None
                            ),
                            "report": (
                                auto_res.report.markdown_summary if auto_res.report else None
                            ),
                        },
                        indent=2,
                    )
                )
            else:
                report = await app.investigate(args.objective)
                print(report.model_dump_json(indent=2))
        case "simulate":
            scenario = Scenario(args.scenario)
            if getattr(args, "autonomous", False):
                auto_res = await app.simulate_autonomous(scenario)
                print(
                    json.dumps(
                        {
                            "investigation_id": str(auto_res.investigation_id),
                            "state": auto_res.state.value,
                            "decision": (
                                auto_res.decision.model_dump(mode="json")
                                if auto_res.decision
                                else None
                            ),
                            "simulated": auto_res.simulated,
                        },
                        indent=2,
                    )
                )
            else:
                sim = Simulation(scenario)
                report = await app.investigate(Intent.OVERVIEW, simulation=sim)
                print(report.model_dump_json(indent=2))
        case "monitor":
            ticks_limit = int(getattr(args, "ticks", 0) or 0)
            if getattr(args, "autonomous", False):
                count = 0
                while ticks_limit == 0 or count < ticks_limit:
                    tick_out = await app.scheduler.run_once()
                    print(tick_out.model_dump_json(), flush=True)
                    count += 1
                    if ticks_limit and count >= ticks_limit:
                        break
                    await asyncio.sleep(app.gateway.settings.monitor_seconds)
            else:
                async for sample in monitor(app):
                    print(sample.model_dump_json(), flush=True)
        case "shell":
            while True:
                try:
                    request = input("NETRA › ").strip()
                except EOFError:
                    return
                if request in {"/stop", "/quit"}:
                    return
                if request:
                    report = await app.investigate(request)
                    print(report.decision.model_dump_json(indent=2))
        case "history":
            print(
                json.dumps(
                    [e.model_dump(mode="json") for e in app.store.recent(args.query)], indent=2
                )
            )
        case "report":
            try:
                print(app.store.get(args.id).model_dump_json(indent=2))
            except KeyError:
                persisted = app.repository.get_investigation(args.id)
                if persisted is None:
                    raise KeyError(args.id) from None
                print(persisted.model_dump_json(indent=2))
        case "feedback":
            updated = False
            try:
                app.store.feedback(args.id, args.outcome == "resolved")
                updated = True
            except KeyError:
                pass
            try:
                app.episodic.record_feedback(args.id, resolved=(args.outcome == "resolved"))
                updated = True
            except KeyError:
                pass
            if not updated:
                raise KeyError(args.id)
            print("Feedback recorded.")
        case "devices":
            print(
                json.dumps(
                    [dev.model_dump(mode="json") for dev in app.repository.list_devices()],
                    indent=2,
                )
            )
        case "topology":
            devices = [d.model_dump(mode="json") for d in app.repository.list_devices()]
            links = [lnk.model_dump(mode="json") for lnk in app.repository.list_links()]
            print(json.dumps({"devices": devices, "links": links}, indent=2))
        case "incidents":
            print(
                json.dumps(
                    [inc.model_dump(mode="json") for inc in app.repository.list_incidents()],
                    indent=2,
                )
            )
        case "providers":
            health = await app.gateway.provider_health()
            print(
                json.dumps(
                    {name: rec.model_dump(mode="json") for name, rec in health.items()},
                    indent=2,
                )
            )
        case "audit":
            print(
                json.dumps(
                    [ev.model_dump(mode="json") for ev in app.repository.list_audit_events()],
                    indent=2,
                )
            )
        case "migrate-db":
            imported = migrate_legacy_v2_store(Path(".netra"), app.db)
            print(json.dumps({"imported_investigations": imported}, indent=2))
        case "serve":
            token = os.getenv("NETRA_API_TOKEN", "")
            if not token and sys.stdin.isatty():
                token = getpass.getpass("Set a private local token (32+ characters): ")
            if len(token) < 32:
                raise ValueError("Missing local token")
            server = create_app(app, token)
            config = uvicorn.Config(
                server,
                host="127.0.0.1",
                port=8765,
                access_log=False,
                proxy_headers=False,
                server_header=False,
            )
            await uvicorn.Server(config).serve()
        case "telegram":
            await run_bot(app)


async def run(args: argparse.Namespace) -> None:
    settings = Settings.load(args.config)
    data_dir = Path(".netra")
    audit(Event.STARTUP)
    if args.command not in {None, "status", "classify", "evaluate"}:
        with closing(Service(settings, data_dir)) as service:
            await run_service(args, service)
        return
    gateway = Gateway(settings, data_dir=data_dir)
    if args.command == "classify":
        result = await gateway.classify(args.objective)
        print(result.model_dump_json(indent=2))
    elif args.command == "evaluate":
        report = await evaluate(gateway, held_out=args.held_out)
        data_dir.mkdir(mode=0o700, exist_ok=True)
        with (data_dir / "evaluations.jsonl").open("a", encoding="utf-8") as history:
            history.write(report.model_dump_json() + "\n")
        print(report.model_dump_json(indent=2))
    else:
        print(json.dumps(await gateway.status(), indent=2))


def main() -> None:
    parser = arguments()
    args = parser.parse_args()
    configure_audit()
    try:
        asyncio.run(run(args))
    except KeyError:
        parser.error("No completed report with that ID")
    except (OSError, ValueError, RuntimeError, sqlite3.Error, SQLAlchemyError, ExceptionGroup):
        if args.command == "telegram":
            parser.error("Telegram disabled or unavailable. Check credentials and review date.")
        if args.command == "serve":
            parser.error("Check local storage and NETRA_API_TOKEN (32+ visible ASCII characters)")
        parser.error("Invalid input, unavailable tool or local storage error")
    except KeyboardInterrupt:
        raise SystemExit(130) from None
