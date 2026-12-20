"""Comprehensive Phase 9 multi-agent, gateway, and tool-fault synthetic simulation suite."""

from collections.abc import AsyncIterator, Mapping
from decimal import Decimal
from enum import StrEnum, auto
from pathlib import Path
from typing import Final, Literal
from uuid import UUID

from pydantic import Field

from netra.audit import Reason
from netra.config import (
    AuthorizationScope,
    Contract,
    Limits,
    ProviderPreferences,
    Settings,
    Targets,
)
from netra.core.exceptions import ProviderUnavailableError
from netra.core.orchestrator import OrchestrationResult, Orchestrator
from netra.core.task_manager import StepRunner
from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage
from netra.llm.contracts import Engine
from netra.llm.gateway import Gateway
from netra.policy import Prices, Terms, cost_status
from netra.schemas.common import LifecycleState, Severity, VerificationStatus
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


class AutonomousScenario(StrEnum):
    """Fourteen deterministic autonomous scenarios covering Phase 9 spec requirements."""

    HEALTHY = auto()
    DNS_TIMEOUT = auto()
    GATEWAY_UNREACHABLE = auto()
    HIGH_LATENCY = auto()
    INTERMITTENT_PACKET_LOSS = auto()
    BANDWIDTH_CONGESTION = auto()
    SERVICE_UNREACHABLE = auto()
    UNEXPECTED_DEVICE_APPEARANCE = auto()
    CONFLICTING_EVIDENCE = auto()
    MULTIPLE_FAULTS = auto()
    AI_PROVIDER_OUTAGE = auto()
    INVALID_MODEL_OUTPUT = auto()
    API_RATE_LIMITING = auto()
    TOOL_EXECUTION_FAILURE = auto()


class ScenarioExpectation(Contract):
    """Assertion specification verifying autonomous scenario behavior and ground truth."""

    scenario: AutonomousScenario
    objective: str = Field(min_length=1, max_length=256)
    expected_state: LifecycleState = LifecycleState.COMPLETED
    expected_verification: VerificationStatus
    expected_severity: Severity
    expected_finding_codes: tuple[str, ...] = ()
    expected_missing_substrings: tuple[str, ...] = ()
    expect_min_waves: int = Field(default=1, ge=1)
    expect_fallback_reason: Reason | None = None
    expect_simulated: Literal[True] = True


SCENARIO_EXPECTATIONS: Final[dict[AutonomousScenario, ScenarioExpectation]] = {
    AutonomousScenario.HEALTHY: ScenarioExpectation(
        scenario=AutonomousScenario.HEALTHY,
        objective="Show network health.",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.INFO,
        expected_finding_codes=(
            "gateway_route_present",
            "dns_resolved",
            "tcp_connected",
            "host_reachable_icmp",
        ),
        expect_min_waves=2,
    ),
    AutonomousScenario.DNS_TIMEOUT: ScenarioExpectation(
        scenario=AutonomousScenario.DNS_TIMEOUT,
        objective="Why is DNS resolution failing?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.INFO,
        expected_finding_codes=("gateway_route_present", "tcp_connected", "host_reachable_icmp"),
        expected_missing_substrings=("dns check was timeout",),
        expect_min_waves=2,
    ),
    AutonomousScenario.GATEWAY_UNREACHABLE: ScenarioExpectation(
        scenario=AutonomousScenario.GATEWAY_UNREACHABLE,
        objective="Can I reach the gateway?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.CRITICAL,
        expected_finding_codes=("host_unreachable_icmp", "tcp_connection_refused"),
        expect_min_waves=2,
    ),
    AutonomousScenario.HIGH_LATENCY: ScenarioExpectation(
        scenario=AutonomousScenario.HIGH_LATENCY,
        objective="Why is my internet slow?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("high_tcp_latency", "high_icmp_latency", "high_jitter"),
        expect_min_waves=2,
    ),
    AutonomousScenario.INTERMITTENT_PACKET_LOSS: ScenarioExpectation(
        scenario=AutonomousScenario.INTERMITTENT_PACKET_LOSS,
        objective="Why is my internet slow?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.CRITICAL,
        expected_finding_codes=(
            "icmp_packet_loss",
            "performance_packet_loss",
            "interface_packet_drops",
        ),
        expect_min_waves=2,
    ),
    AutonomousScenario.BANDWIDTH_CONGESTION: ScenarioExpectation(
        scenario=AutonomousScenario.BANDWIDTH_CONGESTION,
        objective="Why is my internet slow?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=(
            "interface_errors_or_drops",
            "high_tcp_latency",
            "high_jitter",
            "performance_packet_loss",
        ),
        expect_min_waves=2,
    ),
    AutonomousScenario.SERVICE_UNREACHABLE: ScenarioExpectation(
        scenario=AutonomousScenario.SERVICE_UNREACHABLE,
        objective="Can I reach the gateway?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("tcp_connection_refused", "host_reachable_icmp"),
        expect_min_waves=2,
    ),
    AutonomousScenario.UNEXPECTED_DEVICE_APPEARANCE: ScenarioExpectation(
        scenario=AutonomousScenario.UNEXPECTED_DEVICE_APPEARANCE,
        objective="Check for suspicious activity.",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("unexpected_device_observed",),
        expect_min_waves=2,
    ),
    AutonomousScenario.CONFLICTING_EVIDENCE: ScenarioExpectation(
        scenario=AutonomousScenario.CONFLICTING_EVIDENCE,
        objective="Why is DNS resolution failing?",
        expected_verification=VerificationStatus.CONFLICTING_EVIDENCE,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("dns_isolated_failure",),
        expect_min_waves=2,
    ),
    AutonomousScenario.MULTIPLE_FAULTS: ScenarioExpectation(
        scenario=AutonomousScenario.MULTIPLE_FAULTS,
        objective="Show network health.",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.CRITICAL,
        expected_finding_codes=(
            "dns_isolated_failure",
            "tcp_connection_refused",
            "performance_packet_loss",
        ),
        expect_min_waves=2,
    ),
    AutonomousScenario.AI_PROVIDER_OUTAGE: ScenarioExpectation(
        scenario=AutonomousScenario.AI_PROVIDER_OUTAGE,
        objective="Why is my internet slow?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("high_tcp_latency",),
        expect_fallback_reason=Reason.UNAVAILABLE,
        expect_min_waves=2,
    ),
    AutonomousScenario.INVALID_MODEL_OUTPUT: ScenarioExpectation(
        scenario=AutonomousScenario.INVALID_MODEL_OUTPUT,
        objective="Why is my internet slow?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("high_tcp_latency",),
        expect_fallback_reason=Reason.INVALID_OUTPUT,
        expect_min_waves=2,
    ),
    AutonomousScenario.API_RATE_LIMITING: ScenarioExpectation(
        scenario=AutonomousScenario.API_RATE_LIMITING,
        objective="Why is my internet slow?",
        expected_verification=VerificationStatus.OBSERVATIONS_VERIFIED,
        expected_severity=Severity.WARNING,
        expected_finding_codes=("high_tcp_latency",),
        expect_fallback_reason=Reason.QUOTA,
        expect_min_waves=2,
    ),
    AutonomousScenario.TOOL_EXECUTION_FAILURE: ScenarioExpectation(
        scenario=AutonomousScenario.TOOL_EXECUTION_FAILURE,
        objective="Show network health.",
        expected_verification=VerificationStatus.INSUFFICIENT_EVIDENCE,
        expected_severity=Severity.INFO,
        expected_missing_substrings=("interfaces check was unavailable",),
        expect_min_waves=1,
    ),
}


_SIM_LOCAL_TERMS: Final = Terms(
    prices=Prices(
        input_token=Decimal(0),
        output_token=Decimal(0),
        request=Decimal(0),
        cache_read=Decimal(0),
        cache_write=Decimal(0),
        other=Decimal(0),
    ),
    delivery="local",
    free_until=None,
    verified_until=None,
    requires_card=False,
    paid_fallback=False,
    verified=True,
    hard_stop=True,
)


class _FaultyProviderAdapter:
    """In-memory synthetic local provider used to test outage, invalid JSON, and rate limits."""

    def __init__(self, mode: Literal["outage", "invalid_json", "rate_limit"]) -> None:
        self._mode = mode

    @property
    def name(self) -> str:
        return "ollama"

    @property
    def engine(self) -> Engine:
        return "ollama"

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return "local"

    def terms(self) -> Terms:
        return _SIM_LOCAL_TERMS

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider="ollama",
                engine="ollama",
                model_id="sim-local-test",
                delivery="local",
                context_window=4096,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=False,
                privacy_safe=True,
                terms=_SIM_LOCAL_TERMS,
                networking_quality=0.95,
                structured_reliability=0.95,
                tool_reliability=0.95,
            ),
        )

    async def health(self) -> ProviderHealth:
        if self._mode == "outage":
            return ProviderHealth(provider="ollama", available=False, reason=Reason.UNAVAILABLE)
        if self._mode == "rate_limit":
            return ProviderHealth(provider="ollama", available=False, reason=Reason.QUOTA)
        return ProviderHealth(
            provider="ollama", available=True, latency_ms=1.0, discovered_models=("sim-local-test",)
        )

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        return self.models()

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        if self._mode == "outage":
            raise ProviderUnavailableError(
                "Simulated local Ollama daemon outage", reason=Reason.UNAVAILABLE
            )
        if self._mode == "rate_limit":
            raise ProviderUnavailableError("Simulated free quota rate limit", reason=Reason.QUOTA)
        return LLMResponse(
            provider="ollama",
            engine="ollama",
            model_id=model_id or "sim-local-test",
            content="<<< NOT VALID JSON >>>",
            usage=TokenUsage(prompt_tokens=12, completion_tokens=8, total_tokens=20),
            latency_ms=4.0,
        )

    async def stream(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> AsyncIterator[str]:
        raise ProviderUnavailableError(
            "Streaming disabled in simulation", reason=Reason.UNAVAILABLE
        )
        yield ""  # pragma: no cover


class ScenarioRunReport(Contract):
    """Structured result and verification report for a single autonomous simulation run."""

    scenario: AutonomousScenario
    passed: bool
    state: LifecycleState
    verification_status: VerificationStatus
    severity: Severity
    simulated: bool
    route_engine: Engine
    route_reason: Reason | None = None
    waves: int = Field(ge=0)
    finding_codes: tuple[str, ...] = ()
    failures: tuple[str, ...] = ()
    result: OrchestrationResult


class ScenarioSuiteReport(Contract):
    """Aggregated result over all executed synthetic autonomous scenarios."""

    total: int = Field(ge=1)
    passed: int = Field(ge=0)
    failed: int = Field(ge=0)
    reports: tuple[ScenarioRunReport, ...]


def _build_step_runner(scenario: AutonomousScenario) -> StepRunner:
    call_counts: dict[str, int] = {}

    async def _run_tool(
        tool: ToolName, _params: Mapping[str, object], _approval_id: UUID | None
    ) -> ToolResult:
        tool_key = tool.value
        call_counts[tool_key] = call_counts.get(tool_key, 0) + 1

        if scenario == AutonomousScenario.TOOL_EXECUTION_FAILURE:
            return ToolResult(
                tool=tool_key,
                status="unavailable",
                error="Simulated diagnostic utility outage",
                simulated=True,
            )

        if scenario == AutonomousScenario.DNS_TIMEOUT and tool == ToolName.DNS:
            return ToolResult(
                tool=tool_key,
                status="timeout",
                error="Simulated DNS query timeout",
                simulated=True,
            )

        match tool:
            case ToolName.INTERFACES:
                if scenario == AutonomousScenario.INTERMITTENT_PACKET_LOSS:
                    data: dict[str, object] = {
                        "interfaces_total": 3,
                        "interfaces_up": 2,
                        "bytes_sent": 420_000,
                        "bytes_received": 1_850_000,
                        "errors_in": 0,
                        "errors_out": 0,
                        "drops_in": 14,
                        "drops_out": 3,
                    }
                elif scenario == AutonomousScenario.BANDWIDTH_CONGESTION:
                    data = {
                        "interfaces_total": 3,
                        "interfaces_up": 2,
                        "bytes_sent": 95_000_000,
                        "bytes_received": 480_000_000,
                        "errors_in": 2,
                        "errors_out": 1,
                        "drops_in": 28,
                        "drops_out": 19,
                    }
                elif scenario == AutonomousScenario.MULTIPLE_FAULTS:
                    data = {
                        "interfaces_total": 3,
                        "interfaces_up": 2,
                        "bytes_sent": 300_000,
                        "bytes_received": 900_000,
                        "errors_in": 1,
                        "errors_out": 0,
                        "drops_in": 10,
                        "drops_out": 4,
                    }
                else:
                    data = {
                        "interfaces_total": 3,
                        "interfaces_up": 2,
                        "bytes_sent": 125_000,
                        "bytes_received": 840_000,
                        "errors_in": 0,
                        "errors_out": 0,
                        "drops_in": 0,
                        "drops_out": 0,
                    }
                return ToolResult(tool=tool_key, status="ok", data=data, simulated=True)

            case ToolName.ROUTE:
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={"default_route": True, "gateway_ip": "192.168.1.1", "routes": []},
                    simulated=True,
                )

            case ToolName.ARP:
                neighbors: list[dict[str, object]] = [
                    {
                        "ip_address": "192.168.1.1",
                        "mac_address": "aa:bb:cc:dd:ee:01",
                        "interface": "en0",
                        "complete": True,
                    }
                ]
                if scenario == AutonomousScenario.UNEXPECTED_DEVICE_APPEARANCE:
                    neighbors.append(
                        {
                            "ip_address": "172.16.99.99",
                            "mac_address": "de:ad:be:ef:00:99",
                            "interface": "en0",
                            "complete": True,
                        }
                    )
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={"neighbors": neighbors},
                    simulated=True,
                )

            case ToolName.SOCKETS:
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={"total": 12, "listening": 3, "established": 9},
                    simulated=True,
                )

            case ToolName.DNS:
                resolved = scenario not in {
                    AutonomousScenario.CONFLICTING_EVIDENCE,
                    AutonomousScenario.MULTIPLE_FAULTS,
                }
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={
                        "hostname": "app.example.test",
                        "resolved": resolved,
                        "dns_ms": 18.0 if resolved else 32.0,
                    },
                    simulated=True,
                )

            case ToolName.DNS_COMPARE:
                if scenario == AutonomousScenario.MULTIPLE_FAULTS:
                    return ToolResult(
                        tool=tool_key,
                        status="ok",
                        data={
                            "hostname": "app.example.test",
                            "consistent": False,
                            "answers": [
                                {
                                    "resolver": "10.0.0.53",
                                    "addresses": [],
                                    "elapsed_ms": 45.0,
                                }
                            ],
                        },
                        simulated=True,
                    )
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={
                        "hostname": "app.example.test",
                        "consistent": True,
                        "answers": [
                            {
                                "resolver": "10.0.0.53",
                                "addresses": ["10.0.0.20"],
                                "elapsed_ms": 14.0,
                            }
                        ],
                    },
                    simulated=True,
                )

            case ToolName.TCP:
                connected = scenario not in {
                    AutonomousScenario.GATEWAY_UNREACHABLE,
                    AutonomousScenario.SERVICE_UNREACHABLE,
                    AutonomousScenario.MULTIPLE_FAULTS,
                }
                latency_ms = 11.0
                if scenario in {
                    AutonomousScenario.HIGH_LATENCY,
                    AutonomousScenario.AI_PROVIDER_OUTAGE,
                    AutonomousScenario.INVALID_MODEL_OUTPUT,
                    AutonomousScenario.API_RATE_LIMITING,
                }:
                    latency_ms = 420.0
                elif scenario == AutonomousScenario.BANDWIDTH_CONGESTION:
                    latency_ms = 340.0
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={
                        "host": "10.0.0.10",
                        "port": 443,
                        "connected": connected,
                        "latency_ms": latency_ms,
                    },
                    simulated=True,
                )

            case ToolName.PING:
                if scenario == AutonomousScenario.GATEWAY_UNREACHABLE:
                    ping_metrics: dict[str, object] = {
                        "target": "192.168.1.1",
                        "transmitted": 3,
                        "received": 0,
                        "packet_loss_pct": 100.0,
                        "min_ms": None,
                        "avg_ms": None,
                        "max_ms": None,
                        "jitter_ms": None,
                    }
                elif scenario == AutonomousScenario.HIGH_LATENCY:
                    ping_metrics = {
                        "target": "192.168.1.1",
                        "transmitted": 3,
                        "received": 3,
                        "packet_loss_pct": 0.0,
                        "min_ms": 180.0,
                        "avg_ms": 260.0,
                        "max_ms": 340.0,
                        "jitter_ms": 45.0,
                    }
                elif scenario == AutonomousScenario.INTERMITTENT_PACKET_LOSS:
                    ping_metrics = {
                        "target": "192.168.1.1",
                        "transmitted": 10,
                        "received": 7,
                        "packet_loss_pct": 30.0,
                        "min_ms": 35.0,
                        "avg_ms": 95.0,
                        "max_ms": 190.0,
                        "jitter_ms": 22.0,
                    }
                elif scenario == AutonomousScenario.BANDWIDTH_CONGESTION:
                    ping_metrics = {
                        "target": "192.168.1.1",
                        "transmitted": 5,
                        "received": 4,
                        "packet_loss_pct": 20.0,
                        "min_ms": 90.0,
                        "avg_ms": 210.0,
                        "max_ms": 330.0,
                        "jitter_ms": 55.0,
                    }
                elif scenario == AutonomousScenario.MULTIPLE_FAULTS:
                    ping_metrics = {
                        "target": "192.168.1.1",
                        "transmitted": 5,
                        "received": 2,
                        "packet_loss_pct": 60.0,
                        "min_ms": 60.0,
                        "avg_ms": 120.0,
                        "max_ms": 220.0,
                        "jitter_ms": 38.0,
                    }
                else:
                    ping_metrics = {
                        "target": "192.168.1.1",
                        "transmitted": 3,
                        "received": 3,
                        "packet_loss_pct": 0.0,
                        "min_ms": 1.0,
                        "avg_ms": 2.0,
                        "max_ms": 3.0,
                        "jitter_ms": 0.4,
                    }
                return ToolResult(
                    tool=tool_key,
                    status="ok",
                    data={"metrics": ping_metrics},
                    simulated=True,
                )

            case _:
                return ToolResult(tool=tool_key, status="ok", data={"ok": True}, simulated=True)

    return _run_tool


class AutonomousSimulationRunner:
    """Executes all 14 Phase 9 autonomous scenarios through Gateway and Orchestrator."""

    def __init__(self, *, data_dir: Path) -> None:
        self._data_dir = data_dir

    def _build_settings(self, scenario: AutonomousScenario) -> Settings:
        providers = ProviderPreferences(enabled_providers=("python",))
        if scenario in {
            AutonomousScenario.AI_PROVIDER_OUTAGE,
            AutonomousScenario.INVALID_MODEL_OUTPUT,
            AutonomousScenario.API_RATE_LIMITING,
        }:
            providers = ProviderPreferences(enabled_providers=("ollama", "python"))

        return Settings(
            targets=Targets(
                service_ip="10.0.0.10",
                service_port=443,
                dns_name="app.example.test",
            ),
            authorization=AuthorizationScope(
                allowed_subnets=("192.168.1.0/24",),
                allowed_hosts=("192.168.1.1", "10.0.0.10"),
                allowed_resolvers=("10.0.0.53",),
                allow_active_discovery=False,
                allow_packet_capture=False,
                require_approval_for_restricted=True,
            ),
            providers=providers,
            limits=Limits(max_agent_iterations=4, daily_provider_calls=50),
        )

    async def run_scenario(self, scenario: AutonomousScenario) -> ScenarioRunReport:
        spec = SCENARIO_EXPECTATIONS[scenario]
        scenario_dir = self._data_dir / f"sim_{scenario.value}"
        scenario_dir.mkdir(parents=True, exist_ok=True)
        settings = self._build_settings(scenario)
        gateway = Gateway(settings, data_dir=scenario_dir)
        if scenario == AutonomousScenario.AI_PROVIDER_OUTAGE:
            gateway.register_adapter(_FaultyProviderAdapter("outage"))
        elif scenario == AutonomousScenario.INVALID_MODEL_OUTPUT:
            gateway.register_adapter(_FaultyProviderAdapter("invalid_json"))
        elif scenario == AutonomousScenario.API_RATE_LIMITING:
            gateway.register_adapter(_FaultyProviderAdapter("rate_limit"))

        executor = Executor(settings.targets, policy=gateway.policy)
        orchestrator = Orchestrator(gateway, executor, simulated=True)
        result = await orchestrator.run(spec.objective, step_runner=_build_step_runner(scenario))

        failures: list[str] = []
        spend = cost_status()
        if spend["max_api_spend_usd"] != "0.00" or spend["paid_fallback"] is not False:
            failures.append("Spend invariant violated")
        if result.state != spec.expected_state:
            failures.append(f"Expected state {spec.expected_state}, got {result.state}")
        if not result.simulated or (result.report is not None and not result.report.simulated):
            failures.append("Simulated flag missing on orchestration result or report")
        if result.verification is None or result.verification.status != spec.expected_verification:
            got_v = result.verification.status if result.verification else None
            failures.append(f"Expected verification {spec.expected_verification}, got {got_v}")
        if result.decision is None or result.decision.severity != spec.expected_severity:
            got_s = result.decision.severity if result.decision else None
            failures.append(f"Expected severity {spec.expected_severity}, got {got_s}")

        observed_codes = tuple(
            dict.fromkeys(
                finding.code for rep in result.specialist_reports for finding in rep.findings
            )
        )
        for code in spec.expected_finding_codes:
            if code not in observed_codes:
                failures.append(f"Missing expected finding code '{code}'")

        missing_joined = " ".join(result.decision.missing_information) if result.decision else ""
        for sub in spec.expected_missing_substrings:
            if sub not in missing_joined:
                failures.append(f"Missing expected gap note containing '{sub}'")

        if len(result.plans) < spec.expect_min_waves:
            failures.append(
                f"Expected at least {spec.expect_min_waves} wave(s), got {len(result.plans)}"
            )

        if spec.expect_fallback_reason is not None:
            if result.route.engine != "python":
                failures.append(f"Expected python fallback engine, got {result.route.engine}")
            if result.route.reason != spec.expect_fallback_reason:
                failures.append(
                    f"Expected reason {spec.expect_fallback_reason}, got {result.route.reason}"
                )

        if (
            scenario == AutonomousScenario.TOOL_EXECUTION_FAILURE
            and result.decision is not None
            and (
                result.decision.confidence_estimate != 0.0 or result.decision.suspected_root_causes
            )
        ):
            failures.append("Tool failure must yield 0.0 confidence and no suspected causes")

        return ScenarioRunReport(
            scenario=scenario,
            passed=not failures,
            state=result.state,
            verification_status=(
                result.verification.status
                if result.verification is not None
                else VerificationStatus.INSUFFICIENT_EVIDENCE
            ),
            severity=result.decision.severity if result.decision is not None else Severity.INFO,
            simulated=result.simulated,
            route_engine=result.route.engine,
            route_reason=result.route.reason,
            waves=len(result.plans),
            finding_codes=observed_codes,
            failures=tuple(failures),
            result=result,
        )

    async def run_all(self) -> ScenarioSuiteReport:
        reports = [await self.run_scenario(scenario) for scenario in AutonomousScenario]
        passed_count = sum(1 for r in reports if r.passed)
        return ScenarioSuiteReport(
            total=len(reports),
            passed=passed_count,
            failed=len(reports) - passed_count,
            reports=tuple(reports),
        )
