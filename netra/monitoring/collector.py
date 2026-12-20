"""Layer 0 deterministic telemetry collector (no continuous LLM invocations)."""

from collections.abc import Mapping
from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.agents.specialist_base import SpecialistAgent
from netra.agents.traffic import compute_throughput_bps
from netra.audit import AuditComponent, Event, Reason, audit
from netra.config import Contract, Settings
from netra.core.exceptions import EmergencyStopError
from netra.core.task_manager import StepRunner
from netra.database.session import Database
from netra.memory.baseline_store import BaselineHistoryMemory
from netra.schemas.network import NetworkObservation
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


class TelemetrySnapshot(Contract):
    """Normalized Layer 0 monitoring cycle output separating observations from inference."""

    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    results: tuple[ToolResult, ...] = ()
    observations: tuple[NetworkObservation, ...] = ()
    metrics: dict[str, float] = Field(default_factory=dict)
    default_route: bool | None = None
    observed_ips: tuple[str, ...] = ()
    simulated: bool = False


class TelemetryCollector:
    """Collects passive and explicitly authorized checks at intervals without LLM calls."""

    def __init__(
        self,
        settings: Settings,
        executor: Executor,
        *,
        db: Database | None = None,
        simulated: bool = False,
    ) -> None:
        self._settings = settings
        self._executor = executor
        self._memory = BaselineHistoryMemory(db) if db is not None else None
        self.simulated = simulated
        self._previous_interfaces: ToolResult | None = None

    async def collect(
        self,
        *,
        step_runner: StepRunner | None = None,
        now: datetime | None = None,
    ) -> TelemetrySnapshot:
        """Execute permitted Layer 0 checks and normalize raw outputs."""
        if self._executor.policy.emergency_stopped:
            audit(Event.DENIED, reason=Reason.EMERGENCY_STOP, component=AuditComponent.MONITOR)
            raise EmergencyStopError(
                "Emergency stop active during monitoring collection",
                reason=Reason.EMERGENCY_STOP,
            )

        cycle_ts = (now or datetime.now(UTC)).astimezone(UTC)

        async def _run(tool: ToolName, params: Mapping[str, object]) -> ToolResult:
            if step_runner is not None:
                return await step_runner(tool, params, None)
            return await self._executor.run_tool(tool, params=params)

        plan: list[tuple[ToolName, dict[str, object]]] = [
            (ToolName.INTERFACES, {}),
            (ToolName.ROUTE, {}),
            (ToolName.SOCKETS, {}),
            (ToolName.ARP, {}),
        ]
        if self._settings.targets.dns_name:
            plan.append((ToolName.DNS, {"hostname": self._settings.targets.dns_name}))
        if self._settings.targets.service_ip and self._settings.targets.service_port:
            plan.append(
                (
                    ToolName.TCP,
                    {
                        "host": self._settings.targets.service_ip,
                        "port": self._settings.targets.service_port,
                    },
                )
            )
        if self._settings.authorization.allowed_hosts:
            host = self._settings.authorization.allowed_hosts[0]
            plan.append((ToolName.PING, {"target": host, "count": 2, "timeout_s": 2}))

        raw_results: list[ToolResult] = []
        for tool_name, params in plan:
            res = await _run(tool_name, params)
            if self.simulated and not res.simulated:
                res = res.model_copy(update={"simulated": True})
            elif not self.simulated and res.simulated:
                raise ValueError("Live collector cannot ingest simulated tool outputs")
            raw_results.append(res)

        results = tuple(raw_results)
        return self.normalize(results, timestamp=cycle_ts)

    def normalize(
        self,
        results: tuple[ToolResult, ...],
        *,
        timestamp: datetime | None = None,
    ) -> TelemetrySnapshot:
        """Normalize raw ToolResults into structured Layer 0 metrics & NetworkObservations."""
        ts = (timestamp or datetime.now(UTC)).astimezone(UTC)
        if any(r.simulated != self.simulated for r in results):
            raise ValueError("Cannot mix live and simulated telemetry streams")

        observations: list[NetworkObservation] = []
        metrics: dict[str, float] = {}
        default_route: bool | None = None
        observed_ips: list[str] = []

        iface_res = SpecialistAgent.latest_ok(results, ToolName.INTERFACES.value)
        if iface_res is not None and iface_res.data is not None:
            up = SpecialistAgent.get_int(iface_res.data, "interfaces_up")
            total = SpecialistAgent.get_int(iface_res.data, "interfaces_total")
            errors = SpecialistAgent.get_int(iface_res.data, "errors_in") + SpecialistAgent.get_int(
                iface_res.data, "errors_out"
            )
            drops = SpecialistAgent.get_int(iface_res.data, "drops_in") + SpecialistAgent.get_int(
                iface_res.data, "drops_out"
            )
            metrics["interfaces_up"] = float(up)
            metrics["interfaces_total"] = float(total)
            metrics["interface_errors"] = float(errors)
            metrics["interface_drops"] = float(drops)

            bps: float | None = None
            if self._previous_interfaces is not None:
                bps = compute_throughput_bps(self._previous_interfaces, iface_res)
                if bps is not None:
                    metrics["throughput_bps"] = round(bps, 2)
            self._previous_interfaces = iface_res

            observations.append(
                NetworkObservation(
                    timestamp=ts,
                    category="interfaces",
                    status="ok",
                    values={
                        "interfaces_up": up,
                        "interfaces_total": total,
                        "errors": errors,
                        "drops": drops,
                    },
                    simulated=self.simulated,
                )
            )
            if bps is not None:
                observations.append(
                    NetworkObservation(
                        timestamp=ts,
                        category="traffic",
                        status="ok",
                        values={"throughput_bps": round(bps, 2)},
                        simulated=self.simulated,
                    )
                )

        route_res = SpecialistAgent.latest_ok(results, ToolName.ROUTE.value)
        if route_res is not None and route_res.data is not None:
            default_route = bool(route_res.data.get("default_route"))
            metrics["default_route"] = 1.0 if default_route else 0.0
            observations.append(
                NetworkObservation(
                    timestamp=ts,
                    category="route",
                    status="ok",
                    values={"default_route": default_route},
                    simulated=self.simulated,
                )
            )

        dns_res = SpecialistAgent.latest_ok(results, ToolName.DNS.value)
        if dns_res is not None and dns_res.data is not None:
            resolved = bool(dns_res.data.get("resolved"))
            dns_ms = SpecialistAgent.get_float(dns_res.data, "dns_ms")
            metrics["dns_resolved"] = 1.0 if resolved else 0.0
            if resolved:
                metrics["dns_ms"] = round(dns_ms, 2)
            observations.append(
                NetworkObservation(
                    timestamp=ts,
                    category="dns",
                    status="ok",
                    values={"resolved": resolved, "dns_ms": round(dns_ms, 2)},
                    simulated=self.simulated,
                )
            )

        tcp_res = SpecialistAgent.latest_ok(results, ToolName.TCP.value)
        if tcp_res is not None and tcp_res.data is not None:
            connected = bool(tcp_res.data.get("connected"))
            tcp_ms = SpecialistAgent.get_float(tcp_res.data, "latency_ms")
            metrics["tcp_connected"] = 1.0 if connected else 0.0
            if connected:
                metrics["tcp_latency_ms"] = round(tcp_ms, 2)
            observations.append(
                NetworkObservation(
                    timestamp=ts,
                    category="connectivity",
                    status="ok",
                    values={"connected": connected, "latency_ms": round(tcp_ms, 2)},
                    simulated=self.simulated,
                )
            )

        ping_res = SpecialistAgent.latest_ok(results, ToolName.PING.value)
        if ping_res is not None and ping_res.data is not None:
            pm = SpecialistAgent.get_dict(ping_res.data, "metrics")
            if pm:
                loss = SpecialistAgent.get_float(pm, "packet_loss_pct")
                avg_raw = pm.get("avg_ms")
                jitter_raw = pm.get("jitter_ms")
                metrics["packet_loss_pct"] = round(loss, 2)
                if isinstance(avg_raw, int | float):
                    metrics["ping_avg_ms"] = round(float(avg_raw), 2)
                if isinstance(jitter_raw, int | float):
                    metrics["jitter_ms"] = round(float(jitter_raw), 2)
                observations.append(
                    NetworkObservation(
                        timestamp=ts,
                        category="latency",
                        status="ok",
                        values={
                            "packet_loss_pct": round(loss, 2),
                            "avg_ms": metrics.get("ping_avg_ms"),
                            "jitter_ms": metrics.get("jitter_ms"),
                        },
                        simulated=self.simulated,
                    )
                )

        arp_res = SpecialistAgent.latest_ok(results, ToolName.ARP.value)
        if arp_res is not None and arp_res.data is not None:
            for entry in SpecialistAgent.get_list(arp_res.data, "neighbors"):
                if isinstance(entry, dict) and entry.get("complete", True):
                    ip = entry.get("ip_address")
                    if isinstance(ip, str) and ip not in observed_ips:
                        observed_ips.append(ip)
            observations.append(
                NetworkObservation(
                    timestamp=ts,
                    category="devices",
                    status="ok",
                    values={"neighbor_count": len(observed_ips)},
                    simulated=self.simulated,
                )
            )

        if self._memory is not None:
            for obs in observations:
                self._memory.save_observation(obs)

        return TelemetrySnapshot(
            timestamp=ts,
            results=results,
            observations=tuple(observations),
            metrics=metrics,
            default_route=default_route,
            observed_ips=tuple(observed_ips),
            simulated=self.simulated,
        )
