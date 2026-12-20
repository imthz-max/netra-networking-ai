"""Layer 3 Reporter Agent: builds structured and human-readable evidence-backed reports."""

from uuid import UUID

from netra.agents.base import AgentContext, BaseAgent
from netra.agents.specialist_base import SpecialistReport
from netra.agents.verifier import VerificationOutcome
from netra.config import Contract
from netra.llm.contracts import Intent
from netra.policies.redaction import redact_text
from netra.schemas.agents import AgentMessage, AgentRole, FullDecision, MessageType
from netra.schemas.network import TopologyGraph
from netra.tools.contracts import ToolResult


class IncidentReport(Contract):
    """Structured final deliverable combining decision, verification, topology, and markdown."""

    investigation_id: UUID
    intent: Intent
    simulated: bool = False
    decision: FullDecision
    verification: VerificationOutcome
    specialist_reports: tuple[SpecialistReport, ...] = ()
    topology: TopologyGraph | None = None
    text_summary: str
    markdown_summary: str


class ReporterAgent(BaseAgent):
    """Generates auditable incident reports strictly grounded in verified measurements."""

    def __init__(self) -> None:
        super().__init__(AgentRole.REPORTER)

    def render_report(
        self,
        *,
        investigation_id: UUID,
        intent: Intent,
        decision: FullDecision,
        verification: VerificationOutcome,
        specialist_reports: tuple[SpecialistReport, ...] = (),
        results: tuple[ToolResult, ...] = (),
        topology: TopologyGraph | None = None,
        simulated: bool = False,
    ) -> IncidentReport:
        mode_banner = "[SIMULATED DIAGNOSTICS]" if simulated else "[LIVE READ-ONLY DIAGNOSTICS]"
        by_id = {res.id: res for res in results}

        md: list[str] = [
            f"# NETRA Incident Report ({investigation_id})",
            "",
            f"**Mode:** {mode_banner}",
            f"**Intent:** `{intent.value}`",
            f"**Severity:** `{decision.severity.value}`",
            f"**Verification Status:** `{decision.verification_status.value}`",
            (
                f"**Confidence Estimate:** `{decision.confidence_estimate:.2f}` "
                "(heuristic unless noted)"
            ),
            f"**Human Approval Required:** `{decision.human_approval_required}`",
            "",
            "## Incident Summary",
            redact_text(decision.incident_summary, redact_network=False),
            "",
        ]

        if decision.observed_symptoms:
            md.append("## Observed Symptoms")
            for symptom in decision.observed_symptoms:
                md.append(f"- {redact_text(symptom, redact_network=False)}")
            md.append("")

        md.append("## Confirmed Facts (Observed Evidence)")
        if decision.confirmed_facts:
            for fact in decision.confirmed_facts:
                md.append(f"- {redact_text(fact, redact_network=False)}")
        else:
            md.append("- None confirmed in this run.")
        md.append("")

        md.append("## Suspected Root Causes")
        if decision.suspected_root_causes:
            for idx, hyp in enumerate(decision.suspected_root_causes, start=1):
                supp = ", ".join(str(eid)[:8] for eid in hyp.supporting_ids) or "none"
                contra = ", ".join(str(eid)[:8] for eid in hyp.contradicting_ids) or "none"
                md.append(
                    f"{idx}. **{hyp.explanation}** "
                    f"(confidence={hyp.confidence:.2f}, {hyp.confidence_type}; "
                    f"supporting=[{supp}], contradicting=[{contra}])"
                )
                md.append(f"   - Alternative: {hyp.alternative}")
                md.append(f"   - Recommended action: {hyp.action}")
        else:
            md.append("- No root cause confirmed.")
        md.append("")

        if decision.alternative_explanations:
            md.append("## Alternative Explanations & Reference Guidance")
            for alt in decision.alternative_explanations:
                md.append(f"- {redact_text(alt, redact_network=False)}")
            md.append("")

        md.append("## Supporting Evidence References")
        if decision.supporting_evidence_ids:
            for eid in decision.supporting_evidence_ids:
                res = by_id.get(eid)
                if res is not None:
                    sim_tag = " [SIMULATED]" if res.simulated else ""
                    md.append(
                        f"- `{res.tool}` (`{str(eid)[:8]}` status=`{res.status}` "
                        f"at {res.timestamp.isoformat()}){sim_tag}"
                    )
                else:
                    md.append(f"- Evidence `{str(eid)[:8]}`")
        else:
            md.append("- No verified supporting evidence IDs recorded.")
        md.append("")

        if decision.contradicting_evidence:
            md.append("## Contradicting Evidence")
            for eid in decision.contradicting_evidence:
                res = by_id.get(eid)
                label = res.tool if res is not None else "unknown"
                md.append(f"- `{label}` (`{str(eid)[:8]}`)")
            md.append("")

        if verification.rejected_claims:
            md.append("## Rejected Claims")
            for claim in verification.rejected_claims:
                md.append(f"- {redact_text(claim, redact_network=False)}")
            md.append("")

        if verification.notes:
            md.append("## Verification Notes")
            for note in verification.notes:
                md.append(f"- {redact_text(note, redact_network=False)}")
            md.append("")

        if topology is not None:
            md.append("## Topology Summary")
            md.append(
                f"- Devices: {len(topology.devices)}, Links: {len(topology.links)}, "
                f"Subnets: {', '.join(topology.subnets) or 'none'}"
            )
            if topology.appeared_ips:
                md.append(f"- Appeared IPs: {', '.join(topology.appeared_ips)}")
            if topology.disappeared_ips:
                md.append(f"- Disappeared IPs: {', '.join(topology.disappeared_ips)}")
            md.append("")

        md.append("## Recommended Actions")
        for action in decision.recommended_actions:
            md.append(f"- {redact_text(action, redact_network=False)}")
        md.append("")

        md.append("## Missing Information & Limitations")
        if decision.missing_information:
            for item in decision.missing_information:
                md.append(f"- {redact_text(item, redact_network=False)}")
        else:
            md.append("- No critical diagnostic gaps reported for this scope.")

        markdown_summary = "\n".join(md)
        text_summary = (
            f"{mode_banner} [{decision.severity.value.upper()} / "
            f"{decision.verification_status.value}] {decision.incident_summary} "
            f"(confidence={decision.confidence_estimate:.2f}, "
            f"evidence={len(decision.supporting_evidence_ids)}, "
            f"approval_required={decision.human_approval_required})"
        )
        return IncidentReport(
            investigation_id=investigation_id,
            intent=intent,
            simulated=simulated,
            decision=decision,
            verification=verification,
            specialist_reports=specialist_reports,
            topology=topology,
            text_summary=text_summary,
            markdown_summary=markdown_summary,
        )

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]:
        reply = self.build_message(
            investigation_id=context.investigation_id,
            correlation_id=context.correlation_id,
            recipient=AgentRole.SUPERVISOR,
            message_type=MessageType.TASK_RESULT,
            task_id=message.task_id,
            evidence_ids=tuple(r.id for r in context.evidence if r.status == "ok"),
            status="ok",
        )
        return (reply,)
