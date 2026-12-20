"""Layer 5 Mandatory Verification Agent: measurement checks, contradictions, integrity."""

from collections.abc import Callable
from uuid import UUID

from pydantic import Field

from netra.agents.base import AgentContext, BaseAgent
from netra.agents.root_cause import RootCauseAnalysis
from netra.agents.specialist_base import SpecialistAgent, SpecialistFinding, SpecialistReport
from netra.audit import Reason
from netra.config import Contract
from netra.core.exceptions import VerificationError
from netra.llm.base import ChatMessage, LLMRequest
from netra.llm.gateway import Gateway
from netra.schemas.agents import AgentMessage, AgentRole, MessageType
from netra.schemas.common import VerificationStatus
from netra.tools.contracts import ToolResult


class _VerifierLLMVerdict(Contract):
    coherent: bool
    summary: str = Field(min_length=1, max_length=256)


class VerificationOutcome(Contract):
    """Result of mandatory deterministic (and optional model) verification."""

    status: VerificationStatus
    verified_findings: tuple[SpecialistFinding, ...] = ()
    rejected_claims: tuple[str, ...] = ()
    contradicting_evidence_ids: tuple[UUID, ...] = ()
    requested_tools: tuple[str, ...] = ()
    independent_model_checked: bool = False
    model_engine: str | None = None
    notes: tuple[str, ...] = ()


def _check_interfaces_code(code: str, data: dict[str, object]) -> bool:
    up = SpecialistAgent.get_int(data, "interfaces_up")
    if code == "interfaces_up":
        return up > 0
    if code == "no_active_interfaces":
        return up == 0
    if code in {"interface_errors_or_drops", "interface_packet_drops"}:
        errors = SpecialistAgent.get_int(data, "errors_in") + SpecialistAgent.get_int(
            data, "errors_out"
        )
        drops = SpecialistAgent.get_int(data, "drops_in") + SpecialistAgent.get_int(
            data, "drops_out"
        )
        return (drops > 0) if code == "interface_packet_drops" else (errors + drops > 0)
    return code in {
        "interface_traffic_totals",
        "traffic_volume_spike",
        "traffic_incident_correlation",
    }


def _check_route_code(code: str, data: dict[str, object]) -> bool:
    has_default = bool(data.get("default_route"))
    if code in {"default_route_present", "gateway_route_present"}:
        return has_default
    if code in {"no_default_route", "routing_no_default_gateway"}:
        return not has_default
    return code in {"device_appeared", "device_disappeared"}


def _check_dns_code(code: str, data: dict[str, object]) -> bool:
    resolved = bool(data.get("resolved"))
    dns_ms = SpecialistAgent.get_float(data, "dns_ms")
    if code == "dns_resolved":
        return resolved
    if code == "dns_slow_lookup":
        return resolved and dns_ms >= 500.0
    if code == "bottleneck_dns_latency":
        return resolved and dns_ms > 0.0
    if code in {"dns_no_answer", "dns_isolated_failure"}:
        return not resolved
    return False


def _check_dns_compare_code(code: str, data: dict[str, object]) -> bool:
    if code in {"dns_inconsistent_resolvers", "dns_response_divergence"}:
        return not bool(data.get("consistent"))
    if code == "dns_resolvers_consistent":
        return bool(data.get("consistent"))
    return code == "no_defensive_anomalies_observed"


def _check_tcp_code(code: str, data: dict[str, object]) -> bool:
    connected = bool(data.get("connected"))
    if code in {"tcp_connected", "high_tcp_latency"}:
        return connected
    return code == "tcp_connection_refused" and not connected


def _check_ping_code(code: str, data: dict[str, object]) -> bool:
    metrics = SpecialistAgent.get_dict(data, "metrics")
    if not metrics:
        return False
    loss = SpecialistAgent.get_float(metrics, "packet_loss_pct")
    tx = SpecialistAgent.get_int(metrics, "transmitted")
    rx = SpecialistAgent.get_int(metrics, "received")
    if code == "host_reachable_icmp":
        return rx > 0 and loss == 0.0
    if code == "host_unreachable_icmp":
        return rx == 0 and tx > 0
    if code in {"icmp_packet_loss", "performance_packet_loss"}:
        return loss > 0.0
    if code == "high_icmp_latency":
        return isinstance(metrics.get("avg_ms"), int | float)
    if code == "high_jitter":
        return isinstance(metrics.get("jitter_ms"), int | float)
    return False


def _check_http_code(code: str, data: dict[str, object]) -> bool:
    reachable = bool(data.get("reachable"))
    if code == "http_reachable":
        return reachable
    if code == "http_server_error":
        return not reachable
    return False


def _check_traceroute_code(code: str, data: dict[str, object]) -> bool:
    if code == "traceroute_timeout_hops":
        hops = SpecialistAgent.get_list(data, "hops")
        return any(isinstance(h, dict) and h.get("address") is None for h in hops)
    return False


def _check_sockets_code(code: str, data: dict[str, object]) -> bool:
    if code == "unusual_connection_volume":
        return SpecialistAgent.get_int(data, "established") >= 150
    return code in {
        "socket_metadata_summary",
        "service_inventory_change",
        "no_defensive_anomalies_observed",
    }


def _check_inventory_code(code: str, data: dict[str, object]) -> bool:
    if code == "unexpected_device_observed":
        return bool(
            SpecialistAgent.get_list(data, "neighbors") or SpecialistAgent.get_list(data, "hosts")
        )
    return code in {
        "arp_neighbors_observed",
        "authorized_hosts_discovered",
        "device_appeared",
        "device_disappeared",
        "no_defensive_anomalies_observed",
    }


def _check_iperf_code(code: str, data: dict[str, object]) -> bool:
    if code == "throughput_measured":
        summary = SpecialistAgent.get_dict(data, "summary")
        return isinstance(summary.get("bits_per_second"), int | float)
    return False


_TOOL_VALIDATORS: dict[str, Callable[[str, dict[str, object]], bool]] = {
    "interfaces": _check_interfaces_code,
    "route": _check_route_code,
    "dns": _check_dns_code,
    "dns_compare": _check_dns_compare_code,
    "tcp": _check_tcp_code,
    "ping": _check_ping_code,
    "http_check": _check_http_code,
    "traceroute": _check_traceroute_code,
    "sockets": _check_sockets_code,
    "arp": _check_inventory_code,
    "nmap_discovery": _check_inventory_code,
    "iperf3_test": _check_iperf_code,
}


class VerificationAgent(BaseAgent):
    """Mandatory deterministic gate rejecting fabricated claims and conflicting readings."""

    def __init__(self) -> None:
        super().__init__(AgentRole.VERIFIER)

    def verify(
        self,
        *,
        results: tuple[ToolResult, ...],
        reports: tuple[SpecialistReport, ...],
        analysis: RootCauseAnalysis,
        raise_on_reject: bool = False,
    ) -> VerificationOutcome:
        rejected: list[str] = []
        notes: list[str] = []
        verified: list[SpecialistFinding] = []
        requested_tools: list[str] = list(analysis.requested_tools)

        try:
            validated_results = tuple(
                ToolResult.model_validate(item.model_dump()) for item in results
            )
        except Exception as exc:
            rejected.append(f"Invalid ToolResult contract: {type(exc).__name__}")
            return self._finalize(
                status=VerificationStatus.REJECTED,
                verified=(),
                rejected=rejected,
                contradictions=(),
                requested_tools=requested_tools,
                notes=notes,
                raise_on_reject=raise_on_reject,
            )

        if len({item.id for item in validated_results}) != len(validated_results):
            rejected.append("Duplicate ToolResult evidence IDs detected")

        if len({item.simulated for item in validated_results}) > 1:
            rejected.append("Simulated and live ToolResult records cannot be combined")

        by_id: dict[UUID, ToolResult] = {item.id: item for item in validated_results}
        ok_by_tool: dict[str, list[ToolResult]] = {}
        for item in validated_results:
            if item.status == "ok":
                ok_by_tool.setdefault(item.tool, []).append(item)

        knowledge_statements: set[str] = set()
        for report in reports:
            try:
                validated_findings = tuple(
                    SpecialistFinding.model_validate(f.model_dump()) for f in report.findings
                )
            except Exception as exc:
                rejected.append(
                    f"Invalid SpecialistFinding in {report.specialist.value}: {type(exc).__name__}"
                )
                continue

            for finding in validated_findings:
                if not finding.observed:
                    knowledge_statements.add(finding.statement)
                    if finding.specialist != AgentRole.KNOWLEDGE:
                        rejected.append(
                            f"Non-knowledge specialist {finding.specialist.value} emitted "
                            f"ungrounded claim '{finding.code}'"
                        )
                    continue

                if not finding.evidence_ids:
                    rejected.append(
                        f"Observed finding '{finding.code}' omitted supporting evidence IDs"
                    )
                    continue

                cited_results: list[ToolResult] = []
                citation_valid = True
                for ev_id in finding.evidence_ids:
                    rec = by_id.get(ev_id)
                    if rec is None:
                        rejected.append(
                            f"Finding '{finding.code}' cited unknown evidence ID {ev_id}"
                        )
                        citation_valid = False
                    elif rec.status != "ok" or rec.data is None:
                        rejected.append(
                            f"Finding '{finding.code}' cited non-ok tool output ({rec.tool})"
                        )
                        citation_valid = False
                    else:
                        cited_results.append(rec)

                if not citation_valid:
                    continue

                if not _matches_raw_measurement(finding.code, cited_results):
                    rejected.append(
                        f"Finding '{finding.code}' contradicts underlying raw tool measurement"
                    )
                    continue

                verified.append(finding)

        # Ensure RootCauseAnalysis never fabricates evidence IDs or leaks ungrounded knowledge.
        for hyp in analysis.hypotheses:
            for ev_id in hyp.supporting_ids:
                rec = by_id.get(ev_id)
                if rec is None or rec.status != "ok":
                    rejected.append(
                        f"Hypothesis '{hyp.explanation}' cites invalid supporting ID {ev_id}"
                    )
        for ev_id in analysis.supporting_evidence_ids:
            rec = by_id.get(ev_id)
            if rec is None or rec.status != "ok":
                rejected.append(f"Analysis summary cites invalid supporting ID {ev_id}")
        for fact in (*analysis.confirmed_facts, *analysis.observed_symptoms):
            if fact in knowledge_statements:
                rejected.append("Curated knowledge leaked into confirmed facts or symptoms")

        contradictions, conflict_tools = _detect_measurement_conflicts(ok_by_tool)
        for tool in conflict_tools:
            if tool not in requested_tools:
                requested_tools.append(tool)
        for ev_id in analysis.contradicting_evidence_ids:
            if ev_id in by_id and ev_id not in contradictions:
                contradictions.append(ev_id)

        if contradictions:
            notes.append(
                f"Detected {len(contradictions)} conflicting raw tool measurements; "
                "prioritizing actual observations over inferences."
            )

        if rejected:
            status = VerificationStatus.REJECTED
        elif contradictions:
            status = VerificationStatus.CONFLICTING_EVIDENCE
        elif not verified:
            status = VerificationStatus.INSUFFICIENT_EVIDENCE
        else:
            status = VerificationStatus.OBSERVATIONS_VERIFIED

        return self._finalize(
            status=status,
            verified=tuple(verified),
            rejected=rejected,
            contradictions=tuple(contradictions),
            requested_tools=requested_tools,
            notes=notes,
            raise_on_reject=raise_on_reject,
        )

    async def verify_with_optional_model(
        self,
        *,
        gateway: Gateway | None,
        results: tuple[ToolResult, ...],
        reports: tuple[SpecialistReport, ...],
        analysis: RootCauseAnalysis,
        use_model: bool = False,
        raise_on_reject: bool = False,
    ) -> VerificationOutcome:
        """Run mandatory deterministic verification first, then optional independent model audit."""
        outcome = self.verify(
            results=results,
            reports=reports,
            analysis=analysis,
            raise_on_reject=raise_on_reject,
        )
        if not use_model or gateway is None:
            return outcome

        # Send only redacted code/status summaries (never raw IPs, logs, or hostnames).
        summary_lines = [
            f"deterministic_status={outcome.status.value}",
            f"verified_codes={','.join(f.code for f in outcome.verified_findings[:8]) or 'none'}",
            f"hypothesis_count={len(analysis.hypotheses)}",
            f"contradiction_count={len(outcome.contradicting_evidence_ids)}",
            f"rejected_count={len(outcome.rejected_claims)}",
        ]
        request = LLMRequest(
            messages=(
                ChatMessage(
                    role="system",
                    content=(
                        "Audit network diagnostic consistency from structured summary counts. "
                        'Return JSON {"coherent": bool, "summary": str}.'
                    ),
                ),
                ChatMessage(role="user", content="; ".join(summary_lines)),
            ),
            task_category="verification",
            json_schema=_VerifierLLMVerdict.model_json_schema(),
            max_tokens=96,
            temperature=0.0,
        )
        response = await gateway.complete(request)
        if response.engine == "python":
            return outcome

        notes = list(outcome.notes)
        try:
            verdict = _VerifierLLMVerdict.model_validate_json(response.content)
            notes.append(
                f"Independent verifier model ({response.engine}) coherent={verdict.coherent}: "
                f"{verdict.summary}"
            )
            if not verdict.coherent and outcome.status == VerificationStatus.OBSERVATIONS_VERIFIED:
                notes.append(
                    "Raw deterministic measurements remain verified and override model opinion."
                )
        except ValueError:
            notes.append(
                f"Independent verifier model ({response.engine}) produced unparseable response; "
                "ignored in favor of deterministic checks."
            )

        # Agreement between models NEVER promotes REJECTED / CONFLICTING / INSUFFICIENT outcomes.
        return outcome.model_copy(
            update={
                "independent_model_checked": True,
                "model_engine": str(response.engine),
                "notes": tuple(notes),
            }
        )

    def _finalize(
        self,
        *,
        status: VerificationStatus,
        verified: tuple[SpecialistFinding, ...],
        rejected: list[str],
        contradictions: tuple[UUID, ...],
        requested_tools: list[str],
        notes: list[str],
        raise_on_reject: bool,
    ) -> VerificationOutcome:
        if raise_on_reject and status == VerificationStatus.REJECTED:
            raise VerificationError(
                "; ".join(rejected) or "Verification rejected ungrounded claims",
                reason=Reason.INVALID_OUTPUT,
            )
        return VerificationOutcome(
            status=status,
            verified_findings=verified,
            rejected_claims=tuple(dict.fromkeys(rejected)),
            contradicting_evidence_ids=contradictions,
            requested_tools=tuple(dict.fromkeys(requested_tools)),
            notes=tuple(dict.fromkeys(notes)),
        )

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]:
        reply = self.build_message(
            investigation_id=context.investigation_id,
            correlation_id=context.correlation_id,
            recipient=AgentRole.REPORTER,
            message_type=MessageType.VERIFICATION_RESULT,
            task_id=message.task_id,
            evidence_ids=tuple(r.id for r in context.evidence if r.status == "ok"),
            status="ok",
        )
        return (reply,)


def _matches_raw_measurement(code: str, cited_results: list[ToolResult]) -> bool:
    for rec in cited_results:
        validator = _TOOL_VALIDATORS.get(rec.tool)
        if validator is not None and rec.data is not None and validator(code, rec.data):
            return True
    return False


def _detect_measurement_conflicts(
    ok_by_tool: dict[str, list[ToolResult]],
) -> tuple[list[UUID], list[str]]:
    conflicts: list[UUID] = []
    tools_to_repeat: list[str] = []

    def mark(ids: list[UUID], repeat_tool: str) -> None:
        for ev_id in ids:
            if ev_id not in conflicts:
                conflicts.append(ev_id)
        if repeat_tool not in tools_to_repeat:
            tools_to_repeat.append(repeat_tool)

    if (
        len(
            {
                bool(r.data and SpecialistAgent.get_int(r.data, "interfaces_up") > 0)
                for r in ok_by_tool.get("interfaces", [])
            }
        )
        > 1
    ):
        mark([r.id for r in ok_by_tool["interfaces"]], "interfaces")

    if len({bool(r.data and r.data.get("default_route")) for r in ok_by_tool.get("route", [])}) > 1:
        mark([r.id for r in ok_by_tool["route"]], "route")

    if len({bool(r.data and r.data.get("resolved")) for r in ok_by_tool.get("dns", [])}) > 1:
        mark([r.id for r in ok_by_tool["dns"]], "dns")

    if len({bool(r.data and r.data.get("connected")) for r in ok_by_tool.get("tcp", [])}) > 1:
        mark([r.id for r in ok_by_tool["tcp"]], "tcp")

    if (
        len({bool(r.data and r.data.get("reachable")) for r in ok_by_tool.get("http_check", [])})
        > 1
    ):
        mark([r.id for r in ok_by_tool["http_check"]], "http_check")

    if (
        len({bool(r.data and r.data.get("consistent")) for r in ok_by_tool.get("dns_compare", [])})
        > 1
    ):
        mark([r.id for r in ok_by_tool["dns_compare"]], "dns_compare")

    ping_runs = ok_by_tool.get("ping", [])
    ping_states: set[bool] = set()
    for rec in ping_runs:
        if rec.data is None:
            continue
        metrics = SpecialistAgent.get_dict(rec.data, "metrics")
        tx = SpecialistAgent.get_int(metrics, "transmitted")
        rx = SpecialistAgent.get_int(metrics, "received")
        if tx > 0:
            ping_states.add(rx > 0)
    if len(ping_states) > 1:
        mark([r.id for r in ping_runs], "ping")

    dns_runs = ok_by_tool.get("dns", [])
    cmp_runs = ok_by_tool.get("dns_compare", [])
    if dns_runs and cmp_runs:
        dns_failed = any(r.data and r.data.get("resolved") is False for r in dns_runs)
        cmp_ok = any(
            r.data
            and r.data.get("consistent") is True
            and any(
                isinstance(row, dict)
                and isinstance(row.get("addresses"), list)
                and bool(row["addresses"])
                for row in SpecialistAgent.get_list(r.data, "answers")
            )
            for r in cmp_runs
        )
        if dns_failed and cmp_ok:
            mark([r.id for r in (*dns_runs, *cmp_runs)], "dns")

    tcp_up = [r for r in ok_by_tool.get("tcp", []) if r.data and r.data.get("connected") is True]
    http_up = [
        r for r in ok_by_tool.get("http_check", []) if r.data and r.data.get("reachable") is True
    ]
    ping_down = [
        r
        for r in ping_runs
        if r.data is not None
        and SpecialistAgent.get_int(SpecialistAgent.get_dict(r.data, "metrics"), "transmitted") > 0
        and SpecialistAgent.get_int(SpecialistAgent.get_dict(r.data, "metrics"), "received") == 0
    ]
    if ping_down and (tcp_up or http_up):
        mark([r.id for r in (*ping_down, *tcp_up, *http_up)], "traceroute")

    return conflicts, tools_to_repeat
