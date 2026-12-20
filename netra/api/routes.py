"""Full versioned FastAPI router preserving baseline endpoints + all 18 Section 13 routes."""

import asyncio
import contextlib
import secrets
from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    FastAPI,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from netra.api.schemas import (
    ApprovalCreateBody,
    ApprovalDecisionBody,
    ApprovalResponse,
    AuditResponse,
    AutonomousInvestigationResponse,
    Body,
    EmergencyStopBody,
    Feedback,
    IncidentListItem,
    InvestigationDetailResponse,
    ModelsCatalogResponse,
    MonitorControlBody,
    MonitoringOverviewResponse,
    Objective,
    ObservationsBundleResponse,
    Simulate,
    TopologyResponse,
)
from netra.api.stream import recent_bus_events, sse_event_stream
from netra.core.orchestrator import OrchestrationResult
from netra.evaluation import Evaluation
from netra.investigation import Report, Stage
from netra.llm.contracts import Intent
from netra.monitoring import SchedulerStatus
from netra.schemas import ApprovalRequest, ApprovalStatus, RiskLevel, TopologyGraph
from netra.service import Service
from netra.simulations import Scenario, Simulation

_STATIC = Path(__file__).resolve().parents[1] / "static"


def create_app(service: Service, token: str) -> FastAPI:
    """Create hardened loopback FastAPI server with all 18+ endpoints, SSE, and WebSockets."""
    if len(token) < 32 or not token.isascii() or not token.isprintable() or " " in token:
        raise ValueError("A local API token of at least 32 visible ASCII characters is required")

    app = FastAPI(
        title="NETRA",
        version="1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    api = APIRouter(prefix="/api/v1")

    active: asyncio.Task[Report] | None = None
    active_auto: dict[UUID, asyncio.Task[OrchestrationResult]] = {}

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        path = request.url.path
        if path != "/" and not path.startswith("/static/"):
            header = request.headers.get("authorization", "")
            if not secrets.compare_digest(header.encode(), f"Bearer {token}".encode()):
                return JSONResponse({"detail": "Authentication required"}, status_code=401)
        try:
            size = int(request.headers.get("content-length", "0"))
        except ValueError:
            return Response(status_code=400)
        if "transfer-encoding" in request.headers or not 0 <= size <= 4096:
            return Response(status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.get("/", include_in_schema=False)
    async def shell() -> FileResponse:
        return FileResponse(_STATIC / "index.html")

    # 1. System health & status
    @api.get("/status")
    @api.get("/health")
    async def status() -> dict[str, object]:
        settings = service.gateway.settings
        return {
            **await service.gateway.status(),
            "monitor_seconds": settings.monitor_seconds,
            "dns_authorized": settings.targets.dns_name is not None,
            "service_authorized": settings.targets.service_ip is not None,
            "investigating": active is not None or bool(active_auto),
            "scheduler_running": service.scheduler.status().running,
            "active_autonomous_count": len(active_auto),
        }

    # 2. Provider health
    @api.get("/providers/health")
    async def providers_health() -> dict[str, dict[str, object]]:
        health = await service.gateway.provider_health()
        return {name: rec.model_dump(mode="json") for name, rec in health.items()}

    # 3. Available models & catalog
    @api.get("/models", response_model=ModelsCatalogResponse)
    async def available_models() -> ModelsCatalogResponse:
        discovered = await service.gateway.discover_models()
        providers = {
            name: [spec.model_dump(mode="json") for spec in specs]
            for name, specs in discovered.items()
        }
        return ModelsCatalogResponse(
            providers=providers,
            evaluations=service.model_perf.list_evaluations(limit=25),
            usage=service.model_perf.list_usage(limit=25),
        )

    # 4. Model evaluations
    @api.post("/evaluate")
    async def benchmark(body: Body | None = None) -> Evaluation:
        return await service.run_evaluation(held_out=True)

    @api.get("/evaluations")
    def list_evaluations(
        limit: Annotated[int, Query(ge=1, le=100)] = 30,
    ) -> list[dict[str, object]]:
        return [
            rec.model_dump(mode="json") for rec in service.model_perf.list_evaluations(limit=limit)
        ]

    # 5. Provider usage ($0.00 spend)
    @api.get("/usage")
    @api.get("/models/usage")
    def provider_usage(limit: Annotated[int, Query(ge=1, le=100)] = 30) -> list[dict[str, object]]:
        return [rec.model_dump(mode="json") for rec in service.model_perf.list_usage(limit=limit)]

    # 6. Network devices
    @api.get("/devices")
    def list_devices() -> list[dict[str, object]]:
        return [dev.model_dump(mode="json") for dev in service.repository.list_devices()]

    # 7. Network topology
    @api.get("/topology", response_model=TopologyResponse)
    def network_topology() -> TopologyResponse:
        devices = service.repository.list_devices()
        links = service.repository.list_links()
        subnets = service.gateway.settings.authorization.allowed_subnets
        return TopologyResponse(
            devices=devices,
            topology=TopologyGraph(devices=devices, links=links, subnets=subnets),
        )

    # 8. Network observations & baselines
    @api.get("/observations", response_model=ObservationsBundleResponse)
    def network_observations(
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ) -> ObservationsBundleResponse:
        return ObservationsBundleResponse(
            observations=service.baselines.list_observations(limit=limit),
            baselines=service.baselines.list_baselines(),
        )

    # 9. Incidents & anomalies
    @api.get("/incidents", response_model=list[IncidentListItem])
    def list_incidents(limit: Annotated[int, Query(ge=1, le=100)] = 30) -> list[IncidentListItem]:
        return [
            IncidentListItem(**inc.model_dump())
            for inc in service.repository.list_incidents(limit=limit)
        ]

    @api.get("/anomalies")
    def list_anomalies(limit: Annotated[int, Query(ge=1, le=100)] = 30) -> list[dict[str, object]]:
        return [a.model_dump(mode="json") for a in service.baselines.list_anomalies(limit=limit)]

    # 10 & 11 & 12 & 13 & 14. Legacy compatibility + Autonomous investigations + Reports + Evidence
    @api.get("/history")
    def history(query: str = "") -> list[dict[str, object]]:
        return [
            {
                **item.model_dump(),
                "report": service.store.get(item.id) if item.stage == Stage.COMPLETED else None,
            }
            for item in service.store.recent(query)
        ]

    @api.get("/reports/{key}")
    def report(key: UUID) -> Report:
        try:
            return service.store.get(key)
        except KeyError:
            raise HTTPException(404, "No completed report") from None

    @api.post("/feedback/{key}")
    def feedback(key: UUID, body: Feedback) -> dict[str, bool]:
        updated = False
        try:
            service.store.feedback(key, body.resolved)
            updated = True
        except KeyError:
            pass
        try:
            service.episodic.record_feedback(
                key,
                resolved=body.resolved,
                confirmed_root_cause=body.confirmed_root_cause,
                solution_applied=body.solution_applied,
                notes=body.notes,
            )
            updated = True
        except KeyError:
            pass
        if not updated:
            raise HTTPException(404, "No completed report") from None
        return {"resolved": body.resolved}

    async def run(objective: str | Intent, simulation: Simulation | None = None) -> Report:
        nonlocal active
        if active is not None:
            raise HTTPException(409, "Investigation in progress")
        active = asyncio.create_task(service.investigate(objective, simulation=simulation))
        try:
            return await active
        except asyncio.CancelledError:
            raise HTTPException(409, "Cancelled") from None
        finally:
            active = None

    @api.post("/investigations")
    async def investigate(body: Objective) -> Report:
        return await run(body.objective)

    @api.post("/investigations/autonomous", response_model=AutonomousInvestigationResponse)
    async def investigate_autonomous(body: Objective) -> AutonomousInvestigationResponse:
        if active is not None or active_auto:
            raise HTTPException(409, "Investigation in progress")
        task = asyncio.create_task(service.investigate_autonomous(body.objective))
        temp_key = UUID(int=0)
        active_auto[temp_key] = task
        try:
            res = await task
            return AutonomousInvestigationResponse.from_orchestration(res)
        except asyncio.CancelledError:
            raise HTTPException(409, "Cancelled") from None
        finally:
            active_auto.pop(temp_key, None)

    @api.get("/investigations")
    def list_autonomous_investigations(
        limit: Annotated[int, Query(ge=1, le=100)] = 30,
    ) -> list[dict[str, object]]:
        return [
            item.model_dump(mode="json") for item in service.repository.list_investigations(limit)
        ]

    @api.get("/investigations/{key}", response_model=InvestigationDetailResponse)
    def get_autonomous_investigation(key: UUID) -> InvestigationDetailResponse:
        persisted = service.repository.get_investigation(key)
        if persisted is None:
            raise HTTPException(404, "Investigation not found")
        s = persisted.summary
        return InvestigationDetailResponse(
            id=s.id,
            state=s.state,
            intent=s.intent.value,
            iteration=s.iteration,
            escalated_to_user=s.escalated_to_user,
            simulated=s.simulated,
            created_at=s.created_at,
            updated_at=s.updated_at,
            decision=persisted.decision,
            hypotheses=persisted.hypotheses,
            evidence_count=len(persisted.evidence),
            resolved=s.resolved,
        )

    @api.get("/investigations/{key}/report")
    def get_autonomous_report(key: UUID) -> dict[str, object]:
        persisted = service.repository.get_investigation(key)
        if persisted is None or persisted.decision is None:
            raise HTTPException(404, "Investigation report not found")
        return {
            "investigation_id": str(key),
            "intent": persisted.summary.intent.value,
            "simulated": persisted.summary.simulated,
            "decision": persisted.decision.model_dump(mode="json"),
            "hypotheses": [h.model_dump(mode="json") for h in persisted.hypotheses],
            "messages": [m.model_dump(mode="json") for m in persisted.messages],
            "outcome": persisted.outcome.model_dump(mode="json") if persisted.outcome else None,
        }

    @api.get("/investigations/{key}/evidence")
    def get_investigation_evidence(key: UUID) -> list[dict[str, object]]:
        persisted = service.repository.get_investigation(key)
        if persisted is None:
            raise HTTPException(404, "Investigation not found")
        return [ev.model_dump(mode="json") for ev in persisted.evidence]

    @api.post("/cancel")
    async def cancel() -> dict[str, bool]:
        cancelled_auto = any(task.cancel() for task in active_auto.values())
        return {"requested": (active is not None and active.cancel()) or cancelled_auto}

    @api.post("/investigations/{key}/cancel")
    async def cancel_by_id(key: UUID) -> dict[str, bool]:
        task = active_auto.get(key) or active_auto.get(UUID(int=0))
        if task is not None:
            return {"requested": task.cancel()}
        return {"requested": False}

    @api.post("/simulations")
    async def simulate(body: Simulate) -> Report:
        return await run(Intent.OVERVIEW, Simulation(Scenario(body.scenario)))

    @api.post("/simulations/autonomous", response_model=AutonomousInvestigationResponse)
    async def simulate_autonomous(body: Simulate) -> AutonomousInvestigationResponse:
        res = await service.simulate_autonomous(Scenario(body.scenario))
        return AutonomousInvestigationResponse.from_orchestration(res)

    # 15. Monitoring configuration & controls
    @api.get("/monitoring", response_model=MonitoringOverviewResponse)
    @api.get("/monitoring/config", response_model=MonitoringOverviewResponse)
    def monitoring_overview() -> MonitoringOverviewResponse:
        s = service.gateway.settings
        return MonitoringOverviewResponse(
            scheduler=service.scheduler.status(),
            dns_authorized=s.targets.dns_name is not None,
            service_authorized=s.targets.service_ip is not None,
            allowed_hosts_count=len(s.authorization.allowed_hosts),
            allowed_subnets_count=len(s.authorization.allowed_subnets),
            allow_active_discovery=s.authorization.allow_active_discovery,
            allow_packet_capture=s.authorization.allow_packet_capture,
            min_alert_severity=s.alerts.min_severity,
            suppress_duplicates=s.alerts.suppress_duplicates,
            telegram_enabled=s.alerts.telegram_enabled,
            emergency_stopped=service.gateway.policy.emergency_stopped,
        )

    @api.post("/monitoring/control", response_model=SchedulerStatus)
    async def monitoring_control(body: MonitorControlBody) -> SchedulerStatus:
        match body.action:
            case "start":
                service.scheduler.start()
            case "pause":
                service.scheduler.pause()
            case "resume":
                service.scheduler.resume()
            case "stop":
                await service.scheduler.stop()
            case "tick":
                await service.scheduler.run_once()
        return service.scheduler.status()

    # 16. Audit logs
    @api.get("/audit", response_model=list[AuditResponse])
    def audit_logs(limit: Annotated[int, Query(ge=1, le=100)] = 50) -> list[AuditResponse]:
        return [
            AuditResponse.from_record(rec) for rec in service.repository.list_audit_events(limit)
        ]

    # 17 & 18. Approval management & emergency stop
    @api.get("/approvals", response_model=list[ApprovalResponse])
    def list_approvals(limit: Annotated[int, Query(ge=1, le=100)] = 50) -> list[ApprovalResponse]:
        return [
            ApprovalResponse(**req.model_dump())
            for req in service.repository.list_approvals(limit=limit)
        ]

    @api.post("/approvals", response_model=ApprovalResponse)
    def create_approval(body: ApprovalCreateBody) -> ApprovalResponse:
        req: ApprovalRequest = service.gateway.policy.approvals.request(
            action=body.action,
            risk_level=RiskLevel(body.risk_level),
            target_scope=body.target_scope,
            investigation_id=body.investigation_id,
            ttl=timedelta(seconds=body.ttl_seconds),
        )
        service.repository.save_approval(req)
        return ApprovalResponse(**req.model_dump())

    @api.post("/approvals/{key}", response_model=ApprovalResponse)
    def decide_approval(key: UUID, body: ApprovalDecisionBody) -> ApprovalResponse:
        try:
            updated = service.gateway.policy.approvals.decide(key, approved=body.approved)
            service.repository.decide_approval(
                key, ApprovalStatus.APPROVED if body.approved else ApprovalStatus.REJECTED
            )
            return ApprovalResponse(**updated.model_dump())
        except KeyError:
            raise HTTPException(404, "Approval request not found") from None
        except ValueError:
            raise HTTPException(409, "Approval request already decided") from None

    @api.post("/emergency-stop")
    def emergency_stop(body: EmergencyStopBody) -> dict[str, bool]:
        return {"emergency_stopped": service.emergency_stop(active=body.active)}

    # Live event activity feed (JSON, SSE, and authenticated WebSocket)
    @api.get("/events")
    def list_bus_events(limit: Annotated[int, Query(ge=1, le=100)] = 30) -> list[dict[str, object]]:
        return recent_bus_events(service.bus, limit=limit)

    @api.get("/stream/events")
    async def stream_bus_events(once: bool = False) -> StreamingResponse:
        return StreamingResponse(
            sse_event_stream(service.bus, once=once),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    @app.websocket("/api/v1/ws/events")
    async def ws_bus_events(websocket: WebSocket) -> None:
        header = websocket.headers.get("authorization", "")
        if not secrets.compare_digest(header.encode(), f"Bearer {token}".encode()):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        queue: asyncio.Queue[dict[str, object]] = asyncio.Queue(maxsize=64)

        def _forward(ev: object) -> None:
            from netra.api.stream import _format_event
            from netra.core.event_bus import BusEvent

            if isinstance(ev, BusEvent) and not queue.full():
                queue.put_nowait(_format_event(ev))

        service.bus.subscribe(_forward)
        try:
            for item in recent_bus_events(service.bus, limit=5):
                await websocket.send_json(item)
            while True:
                recv_task = asyncio.create_task(websocket.receive())
                send_task = asyncio.create_task(queue.get())
                done, pending = await asyncio.wait(
                    {recv_task, send_task},
                    timeout=15.0,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await p
                if not done or recv_task in done:
                    if (
                        recv_task in done
                        and recv_task.result().get("type") == "websocket.disconnect"
                    ):
                        break
                    if not done:
                        break
                if send_task in done:
                    await websocket.send_json(send_task.result())
        except (TimeoutError, WebSocketDisconnect):
            pass
        finally:
            service.bus.unsubscribe(_forward)

    app.include_router(api)
    app.mount("/static", StaticFiles(directory=_STATIC), name="static")
    return app
