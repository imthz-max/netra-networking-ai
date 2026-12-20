from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

import pytest

from netra.agents import (
    ConnectivityAgent,
    DefensiveSecurityAgent,
    DiscoveryAgent,
    DnsAgent,
    NetworkKnowledgeAgent,
    PerformanceAgent,
    ReporterAgent,
    RootCauseAgent,
    SpecialistFinding,
    SpecialistReport,
    TrafficAgent,
    VerificationAgent,
)
from netra.config import AuthorizationScope, Settings, Targets
from netra.core.event_bus import EventBus
from netra.core.exceptions import VerificationError
from netra.core.orchestrator import Orchestrator
from netra.decision import decide_full
from netra.llm.base import LLMRequest, LLMResponse, ModelSpec, ProviderHealth, TokenUsage
from netra.llm.contracts import Engine, Intent
from netra.llm.gateway import Gateway
from netra.policy import Prices, Terms
from netra.schemas import (
    AgentRole,
    FullDecision,
    LifecycleState,
    Severity,
    VerificationStatus,
)
from netra.tools.contracts import ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


def _healthy_results() -> tuple[ToolResult, ...]:
    return (
        ToolResult(
            tool="interfaces",
            status="ok",
            simulated=True,
            data={
                "interfaces_up": 1,
                "interfaces_total": 1,
                "bytes_sent": 4096,
                "bytes_received": 8192,
                "errors_in": 0,
                "errors_out": 0,
                "drops_in": 0,
                "drops_out": 0,
            },
        ),
        ToolResult(
            tool="route",
            status="ok",
            simulated=True,
            data={"default_route": True, "gateway_ip": "192.168.1.1"},
        ),
        ToolResult(
            tool="tcp",
            status="ok",
            simulated=True,
            data={"host": "10.0.0.10", "port": 443, "connected": True, "latency_ms": 14.0},
        ),
        ToolResult(
            tool="dns",
            status="ok",
            simulated=True,
            data={"hostname": "app.example.test", "resolved": True, "dns_ms": 12.5},
        ),
    )


def test_root_cause_synthesis_competing_hypotheses_and_knowledge_separation() -> None:
    results = (
        ToolResult(
            tool="interfaces",
            status="ok",
            simulated=True,
            data={
                "interfaces_up": 1,
                "interfaces_total": 1,
                "bytes_sent": 100,
                "bytes_received": 200,
            },
        ),
        ToolResult(
            tool="route",
            status="ok",
            simulated=True,
            data={"default_route": True, "gateway_ip": "192.168.1.1"},
        ),
        ToolResult(
            tool="tcp",
            status="ok",
            simulated=True,
            data={"host": "10.0.0.10", "port": 443, "connected": True, "latency_ms": 18.0},
        ),
        ToolResult(
            tool="dns",
            status="ok",
            simulated=True,
            data={"hostname": "app.example.test", "resolved": False, "dns_ms": 9.0},
        ),
    )
    auth = AuthorizationScope(allowed_hosts=("192.168.1.1", "10.0.0.10"))
    targets = Targets(dns_name="app.example.test", service_ip="10.0.0.10", service_port=443)
    disc = DiscoveryAgent(authorization=auth, targets=targets).analyze_results(results)
    conn = ConnectivityAgent().analyze_results(results)
    dns = DnsAgent().analyze_results(results)
    perf = PerformanceAgent().analyze_results(results)
    traffic = TrafficAgent().analyze_results(results)
    sec = DefensiveSecurityAgent(authorization=auth, targets=targets).analyze_results(results)
    know = NetworkKnowledgeAgent(
        intent=Intent.DNS,
        finding_codes=("dns_isolated_failure",),
        prior_incidents=("Prior upstream DNS outage on resolver",),
    ).analyze_results(results)

    analysis = RootCauseAgent().synthesize(
        reports=(disc, conn, dns, perf, traffic, sec, know),
        results=results,
    )
    assert len(analysis.hypotheses) >= 2
    assert analysis.hypotheses[0].confidence >= analysis.hypotheses[1].confidence
    assert "DNS resolution failed" in analysis.hypotheses[0].explanation
    assert "dns_compare" in analysis.requested_tools
    # Curated knowledge never leaks into live observed facts/symptoms.
    assert not any("Documented procedure" in f for f in analysis.confirmed_facts)
    assert not any("Historical reference" in f for f in analysis.observed_symptoms)
    assert any("Documented procedure" in alt for alt in analysis.alternative_explanations)
    assert analysis.topology_summary["devices"] >= 2


def test_root_cause_cross_layer_icmp_blocked_while_tcp_open() -> None:
    results = (
        ToolResult(
            tool="ping",
            status="ok",
            simulated=True,
            data={
                "target": "10.0.0.10",
                "metrics": {"transmitted": 3, "received": 0, "packet_loss_pct": 100.0},
            },
        ),
        ToolResult(
            tool="tcp",
            status="ok",
            simulated=True,
            data={"host": "10.0.0.10", "port": 443, "connected": True, "latency_ms": 11.0},
        ),
    )
    conn = ConnectivityAgent().analyze_results(results)
    analysis = RootCauseAgent().synthesize(reports=(conn,), results=results)
    explanations = [h.explanation for h in analysis.hypotheses]
    assert any("filters ICMP" in text for text in explanations)
    assert analysis.contradicting_evidence_ids == (results[0].id, results[1].id)


def test_verifier_rejects_fabricated_tampered_and_ungrounded_claims() -> None:
    results = _healthy_results()
    dns_ok = results[3]

    # 1. Tampered claim via model_copy citing wrong DNS reality.
    fake_finding = SpecialistFinding.model_construct(
        specialist=AgentRole.DNS,
        code="dns_no_answer",
        severity=Severity.WARNING,
        statement="Fabricated DNS outage.",
        evidence_ids=(dns_ok.id,),
        observed=True,
    )
    report = SpecialistReport(specialist=AgentRole.DNS, findings=(fake_finding,))
    analysis = RootCauseAgent().synthesize(reports=(report,), results=results)
    outcome = VerificationAgent().verify(results=results, reports=(report,), analysis=analysis)
    assert outcome.status == VerificationStatus.REJECTED
    assert outcome.rejected_claims

    with pytest.raises(VerificationError):
        VerificationAgent().verify(
            results=results,
            reports=(report,),
            analysis=analysis,
            raise_on_reject=True,
        )

    # 2. Missing evidence_ids bypassed with model_construct -> rejected.
    ungrounded = fake_finding.model_copy(
        update={"code": "dns_resolved", "severity": Severity.INFO, "evidence_ids": ()}
    )
    bad_report = SpecialistReport.model_construct(specialist=AgentRole.DNS, findings=(ungrounded,))
    outcome_ungrounded = VerificationAgent().verify(
        results=results,
        reports=(bad_report,),
        analysis=RootCauseAgent().synthesize(reports=(bad_report,), results=results),
    )
    assert outcome_ungrounded.status == VerificationStatus.REJECTED

    # 3. Curated knowledge leaked into confirmed_facts -> rejected.
    know = NetworkKnowledgeAgent(intent=Intent.DNS).analyze_results(results)
    tampered_analysis = (
        RootCauseAgent()
        .synthesize(reports=(know,), results=results)
        .model_copy(update={"confirmed_facts": (know.findings[0].statement,)})
    )
    leaked = VerificationAgent().verify(
        results=results, reports=(know,), analysis=tampered_analysis
    )
    assert leaked.status == VerificationStatus.REJECTED


def test_verifier_detects_repeat_and_cross_tool_contradictions() -> None:
    dns_fail = ToolResult(
        tool="dns",
        status="ok",
        simulated=True,
        data={"hostname": "app.example.test", "resolved": False, "dns_ms": 5.0},
    )
    dns_pass = ToolResult(
        tool="dns",
        status="ok",
        simulated=True,
        data={"hostname": "app.example.test", "resolved": True, "dns_ms": 8.0},
    )
    results = (dns_fail, dns_pass)
    dns_report = DnsAgent().analyze_results(results)
    analysis = RootCauseAgent().synthesize(reports=(dns_report,), results=results)
    outcome = VerificationAgent().verify(results=results, reports=(dns_report,), analysis=analysis)
    assert outcome.status == VerificationStatus.CONFLICTING_EVIDENCE
    assert set(outcome.contradicting_evidence_ids) == {dns_fail.id, dns_pass.id}
    assert "dns" in outcome.requested_tools


class _StubModelAdapter:
    def __init__(self, payload: str, *, engine: Engine = "ollama") -> None:
        self._payload = payload
        self._engine: Engine = engine

    @property
    def name(self) -> str:
        return "ollama"

    @property
    def engine(self) -> Engine:
        return self._engine

    @property
    def delivery(self) -> Literal["local", "hosted"]:
        return "local"

    def terms(self) -> Terms:
        return Terms(
            prices=Prices(
                input_token=Decimal(0),
                output_token=Decimal(0),
                request=Decimal(0),
                cache_read=Decimal(0),
                image=Decimal(0),
                internal_reasoning=Decimal(0),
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

    async def health(self) -> ProviderHealth:
        return ProviderHealth(provider="ollama", available=True, discovered_models=("qwen3:1.7b",))

    async def discover_models(self) -> tuple[ModelSpec, ...]:
        return self.models()

    def models(self) -> tuple[ModelSpec, ...]:
        return (
            ModelSpec(
                provider="ollama",
                engine="ollama",
                model_id="qwen3:1.7b",
                delivery="local",
                privacy_safe=True,
                terms=self.terms(),
                networking_quality=0.9,
                structured_reliability=0.9,
            ),
        )

    async def complete(self, request: LLMRequest, *, model_id: str | None = None) -> LLMResponse:
        return LLMResponse(
            provider="ollama",
            engine=self._engine,
            model_id=model_id or "qwen3:1.7b",
            content=self._payload,
            usage=TokenUsage(prompt_tokens=20, completion_tokens=10, total_tokens=30),
            latency_ms=4.0,
        )

    def stream(self, request: LLMRequest, *, model_id: str | None = None) -> AsyncIterator[str]:
        async def _gen() -> AsyncIterator[str]:
            yield self._payload

        return _gen()


async def test_independent_model_cannot_override_measurements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("netra.llm.router._OFFLINE_ADAPTERS", (_StubModelAdapter,))
    settings = Settings.model_validate({"providers": {"enabled_providers": ["ollama", "python"]}})
    gw = Gateway(settings, data_dir=tmp_path)

    # Case 1: Model says coherent=True, yet measurements conflict -> stays CONFLICTING!
    agreeing = _StubModelAdapter('{"coherent": true, "summary": "Everything looks fine"}')
    gw.register_adapter(agreeing)
    dns_fail = ToolResult(
        tool="dns",
        status="ok",
        simulated=True,
        data={"hostname": "app.example.test", "resolved": False, "dns_ms": 5.0},
    )
    dns_pass = ToolResult(
        tool="dns",
        status="ok",
        simulated=True,
        data={"hostname": "app.example.test", "resolved": True, "dns_ms": 8.0},
    )
    conflict_results = (dns_fail, dns_pass)
    rep = DnsAgent().analyze_results(conflict_results)
    analysis = RootCauseAgent().synthesize(reports=(rep,), results=conflict_results)
    outcome = await VerificationAgent().verify_with_optional_model(
        gateway=gw,
        results=conflict_results,
        reports=(rep,),
        analysis=analysis,
        use_model=True,
    )
    assert outcome.independent_model_checked is True
    assert outcome.status == VerificationStatus.CONFLICTING_EVIDENCE

    # Case 2: Raw measurements are verified, model disagrees -> measurements win!
    disagreeing = _StubModelAdapter('{"coherent": false, "summary": "Doubtful"}')
    gw2 = Gateway(settings, data_dir=tmp_path / "gw2")
    gw2.register_adapter(disagreeing)
    healthy = _healthy_results()
    healthy_rep = DnsAgent().analyze_results(healthy)
    healthy_analysis = RootCauseAgent().synthesize(reports=(healthy_rep,), results=healthy)
    outcome_healthy = await VerificationAgent().verify_with_optional_model(
        gateway=gw2,
        results=healthy,
        reports=(healthy_rep,),
        analysis=healthy_analysis,
        use_model=True,
    )
    assert outcome_healthy.independent_model_checked is True
    assert outcome_healthy.status == VerificationStatus.OBSERVATIONS_VERIFIED
    assert any("override model opinion" in note for note in outcome_healthy.notes)


def test_decide_full_and_reporter_all_statuses() -> None:
    inv_id = uuid4()
    results = _healthy_results()
    disc = DiscoveryAgent().analyze_results(results)
    conn = ConnectivityAgent().analyze_results(results)
    dns = DnsAgent().analyze_results(results)
    reports = (disc, conn, dns)

    analysis = RootCauseAgent().synthesize(reports=reports, results=results)
    verified = VerificationAgent().verify(results=results, reports=reports, analysis=analysis)
    decision: FullDecision = decide_full(
        intent=Intent.OVERVIEW,
        results=results,
        analysis=analysis,
        verification=verified,
    )
    assert decision.verification_status == VerificationStatus.OBSERVATIONS_VERIFIED
    assert decision.severity == Severity.INFO
    assert decision.confidence_estimate > 0.0
    assert decision.human_approval_required is False

    report = ReporterAgent().render_report(
        investigation_id=inv_id,
        intent=Intent.OVERVIEW,
        decision=decision,
        verification=verified,
        specialist_reports=reports,
        results=results,
        topology=disc.topology,
        simulated=True,
    )
    assert "[SIMULATED DIAGNOSTICS]" in report.markdown_summary
    assert str(results[0].id)[:8] in report.markdown_summary
    assert report.decision == decision

    # Insufficient evidence & approval flag.
    pending_probe = (
        ToolResult(tool="nmap_discovery", status="approval_required", error="needs ok"),
    )
    empty_analysis = RootCauseAgent().synthesize(reports=(), results=pending_probe)
    empty_verif = VerificationAgent().verify(
        results=pending_probe, reports=(), analysis=empty_analysis
    )
    approval_decision = decide_full(
        intent=Intent.DISCOVERY,
        results=pending_probe,
        analysis=empty_analysis,
        verification=empty_verif,
        approval_required=True,
    )
    assert approval_decision.verification_status == VerificationStatus.INSUFFICIENT_EVIDENCE
    assert approval_decision.human_approval_required is True
    assert approval_decision.severity == Severity.WARNING


async def test_orchestrator_end_to_end_phase5_and_conflict_replan(tmp_path: Path) -> None:
    settings = Settings.model_validate(
        {
            "targets": {
                "dns_name": "app.example.test",
                "service_ip": "10.0.0.10",
                "service_port": 443,
            },
            "authorization": {
                "allowed_hosts": ["192.168.1.1", "10.0.0.10"],
                "allowed_resolvers": ["1.1.1.1"],
            },
            "limits": {"max_agent_iterations": 3},
        }
    )
    gw = Gateway(settings, data_dir=tmp_path)
    bus = EventBus()
    orch = Orchestrator(
        gw,
        Executor(settings.targets, policy=gw.policy),
        bus=bus,
        simulated=True,
    )

    dns_calls = 0

    async def conflict_then_resolved_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        nonlocal dns_calls
        if tool == ToolName.INTERFACES:
            return ToolResult(
                tool="interfaces",
                status="ok",
                simulated=True,
                data={
                    "interfaces_up": 1,
                    "interfaces_total": 1,
                    "bytes_sent": 100,
                    "bytes_received": 200,
                },
            )
        if tool == ToolName.ROUTE:
            return ToolResult(
                tool="route",
                status="ok",
                simulated=True,
                data={"default_route": True, "gateway_ip": "192.168.1.1"},
            )
        if tool == ToolName.DNS:
            dns_calls += 1
            return ToolResult(
                tool="dns",
                status="ok",
                simulated=True,
                data={"hostname": "app.example.test", "resolved": False, "dns_ms": 11.0},
            )
        if tool == ToolName.DNS_COMPARE:
            # Wave 2 returns consistent valid answer, contradicting DNS failure.
            return ToolResult(
                tool="dns_compare",
                status="ok",
                simulated=True,
                data={
                    "hostname": "app.example.test",
                    "consistent": True,
                    "answers": [{"resolver": "1.1.1.1", "addresses": ["10.0.0.10"], "dns_ms": 9.0}],
                },
            )
        if tool == ToolName.PING:
            return ToolResult(
                tool="ping",
                status="ok",
                simulated=True,
                data={
                    "target": "192.168.1.1",
                    "metrics": {
                        "transmitted": 3,
                        "received": 3,
                        "packet_loss_pct": 0.0,
                        "avg_ms": 4.0,
                    },
                },
            )
        return ToolResult(tool=tool.value, status="ok", simulated=True, data={"ok": True})

    result = await orch.run("DNS lookup keeps failing", step_runner=conflict_then_resolved_runner)
    assert result.state == LifecycleState.COMPLETED
    assert dns_calls == 2  # Initial wave 1 + conflict tie-breaker wave 3!
    assert len(result.plans) == 3
    assert result.analysis is not None
    assert result.verification is not None
    assert result.verification.status == VerificationStatus.CONFLICTING_EVIDENCE
    assert result.decision is not None
    assert result.decision.verification_status == VerificationStatus.CONFLICTING_EVIDENCE
    assert result.report is not None
    assert "[SIMULATED DIAGNOSTICS]" in result.report.text_summary
    assert result.topology is not None and len(result.topology.devices) >= 2
    assert any(ev.event_type == "state.verifying" for ev in bus.events_for(result.investigation_id))
    assert any(ev.event_type == "state.reporting" for ev in bus.events_for(result.investigation_id))
    assert datetime.now(UTC).year >= 2026
