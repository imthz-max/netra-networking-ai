"""Inference is tentative. Verification applies to observations, never a diagnosis."""

from typing import Literal
from uuid import UUID

from netra.agents.root_cause import RootCauseAnalysis
from netra.agents.verifier import VerificationOutcome
from netra.config import Contract
from netra.llm.contracts import Intent
from netra.schemas.agents import FullDecision, HypothesisRecord
from netra.schemas.common import Severity, VerificationStatus
from netra.specialists import Fact, Finding
from netra.tools.contracts import Evidence, ToolResult
from netra.verifier import verify


class Hypothesis(Contract):
    explanation: str
    alternative: str
    supporting_ids: tuple[UUID, ...]
    heuristic_confidence: float
    action: str


class Decision(Contract):
    summary: str
    severity: Literal["info", "warning", "critical"]
    verification: Literal["observations_verified", "insufficient_evidence", "conflicting_evidence"]
    facts: tuple[Fact, ...]
    hypotheses: tuple[Hypothesis, ...]
    contradicting_ids: tuple[UUID, ...]
    missing: tuple[str, ...]
    human_approval_required: Literal[False] = False


# Confidence is a triage ordering, not a calibrated probability.
_GUIDE = {
    Finding.NO_INTERFACES: (
        0.85,
        "No active local network interface",
        "Interface state may be changing.",
        "Check the intended Wi-Fi or Ethernet link and repeat the observation.",
    ),
    Finding.NO_DEFAULT_ROUTE: (
        0.70,
        "Missing IPv4 default route may limit off-subnet access",
        "Specific routes, VPN policies or IPv6 may still supply connectivity.",
        "Review the expected IPv4 route with the network administrator.",
    ),
    Finding.NO_ANSWER: (
        0.55,
        "The configured name may lack an address record",
        "A local resolver or split DNS policy could also yield no answer.",
        "Verify the authorized name, expected record and resolver configuration.",
    ),
    Finding.REFUSED: (
        0.65,
        "The configured service may not be listening",
        "The service policy could also reject the connection.",
        "Confirm the expected service state and port with its owner.",
    ),
    Finding.SLOW_CONNECT: (
        0.35,
        "The path to the configured service may be slow",
        "Service load can delay a connection.",
        "Compare repeated authorized connection times against a normal period.",
    ),
    Finding.SLOW_LOOKUP: (
        0.35,
        "Name resolution may be adding delay",
        "An uncached lookup may take longer than subsequent requests.",
        "Compare additional authorized lookup times with the network baseline.",
    ),
}


def decide(intent: Intent, evidence: tuple[Evidence, ...], facts: tuple[Fact, ...]) -> Decision:
    conflicts = verify(evidence, facts)
    missing = [
        f"{e.tool.value} check was {e.status.replace('_', ' ')}."
        for e in evidence
        if e.status != "ok"
    ]
    if intent == Intent.UNKNOWN:
        missing.append("Specify a network symptom or ask for network health.")
    if intent == Intent.SECURITY:
        missing.append(
            "Interface and routing snapshots alone cannot establish a security incident."
        )
    if intent == Intent.PERFORMANCE:
        missing.append("Packet loss and link capacity were not measured.")
    if conflicts:
        missing.append("Repeat the conflicting observations under the same conditions.")

    hypotheses = []
    for fact in facts:
        if fact.finding not in _GUIDE or fact.evidence_id in conflicts:
            continue
        weight, explanation, alternative, action = _GUIDE[fact.finding]
        hypotheses.append(
            Hypothesis(
                explanation=explanation,
                alternative=alternative,
                action=action,
                supporting_ids=(fact.evidence_id,),
                heuristic_confidence=weight,
            )
        )
    hypotheses.sort(key=lambda h: h.heuristic_confidence, reverse=True)
    high = any(f.finding == Finding.NO_INTERFACES and f.evidence_id not in conflicts for f in facts)
    summary = "No fault established by the available checks."
    if hypotheses:
        summary = hypotheses[0].explanation + "."
    elif not facts:
        summary = "Insufficient evidence to diagnose a fault."
    if conflicts:
        summary = "Measurements disagree. Repeat the affected checks."
    return Decision(
        summary=summary,
        facts=facts,
        hypotheses=tuple(hypotheses),
        verification="conflicting_evidence"
        if conflicts
        else (
            "insufficient_evidence"
            if not facts or (not hypotheses and missing)
            else "observations_verified"
        ),
        severity="critical" if high else "warning" if hypotheses or conflicts else "info",
        contradicting_ids=conflicts,
        missing=tuple(missing),
    )


def decide_full(
    *,
    intent: Intent,
    results: tuple[ToolResult, ...],
    analysis: RootCauseAnalysis,
    verification: VerificationOutcome,
    approval_required: bool = False,
) -> FullDecision:
    """Layer 6 decision engine producing the full 13-field structured NETRA decision."""
    need_approval = approval_required or any(r.status == "approval_required" for r in results)
    verified_ids = {ev_id for f in verification.verified_findings for ev_id in f.evidence_ids}
    contradictions = verification.contradicting_evidence_ids
    contradiction_set = set(contradictions)

    verified_facts = tuple(
        dict.fromkeys(f.statement[:512] for f in verification.verified_findings if f.observed)
    )
    verified_symptoms = tuple(
        dict.fromkeys(
            f.statement[:512]
            for f in verification.verified_findings
            if f.observed and f.severity in {Severity.WARNING, Severity.CRITICAL}
        )
    )
    supporting_ids = tuple(
        dict.fromkeys(ev_id for ev_id in analysis.supporting_evidence_ids if ev_id in verified_ids)
    )
    if not supporting_ids and verification.verified_findings:
        supporting_ids = tuple(
            dict.fromkeys(ev_id for f in verification.verified_findings for ev_id in f.evidence_ids)
        )

    missing_items = list(analysis.missing_information)
    for claim in verification.rejected_claims:
        note = f"rejected: {claim}"
        if note not in missing_items:
            missing_items.append(note)
    missing_tuple = tuple(item[:512] for item in missing_items)

    if verification.status == VerificationStatus.REJECTED:
        return FullDecision(
            incident_summary="Verification rejected ungrounded or fabricated claims.",
            observed_symptoms=verified_symptoms,
            confirmed_facts=verified_facts,
            suspected_root_causes=(),
            alternative_explanations=tuple(x[:512] for x in analysis.alternative_explanations),
            supporting_evidence_ids=(),
            contradicting_evidence=contradictions,
            confidence_estimate=0.0,
            severity=Severity.CRITICAL,
            recommended_actions=(
                "Re-run authorized baseline diagnostics and inspect rejected verification claims.",
            ),
            missing_information=missing_tuple,
            verification_status=VerificationStatus.REJECTED,
            human_approval_required=need_approval,
        )

    kept_hypotheses = tuple(
        hyp
        for hyp in analysis.hypotheses
        if hyp.supporting_ids and set(hyp.supporting_ids).issubset(verified_ids)
    )

    if verification.status == VerificationStatus.CONFLICTING_EVIDENCE:
        non_conflicting = tuple(
            hyp for hyp in kept_hypotheses if not (set(hyp.supporting_ids) <= contradiction_set)
        )
        actions = ["Repeat conflicting diagnostic checks before making changes."]
        for hyp in non_conflicting:
            if hyp.action not in actions:
                actions.append(hyp.action)
        has_critical = any(
            f.severity == Severity.CRITICAL and not (set(f.evidence_ids) <= contradiction_set)
            for f in verification.verified_findings
        )
        top_conf = min(0.45, max((h.confidence for h in non_conflicting), default=0.25))
        return FullDecision(
            incident_summary="Measurements disagree across runs. Repeat the affected checks.",
            observed_symptoms=verified_symptoms,
            confirmed_facts=verified_facts,
            suspected_root_causes=non_conflicting,
            alternative_explanations=tuple(x[:512] for x in analysis.alternative_explanations),
            supporting_evidence_ids=tuple(
                ev_id for ev_id in supporting_ids if ev_id not in contradiction_set
            ),
            contradicting_evidence=contradictions,
            confidence_estimate=round(top_conf, 2),
            severity=Severity.CRITICAL if has_critical else Severity.WARNING,
            recommended_actions=tuple(a[:512] for a in actions),
            missing_information=missing_tuple,
            verification_status=VerificationStatus.CONFLICTING_EVIDENCE,
            human_approval_required=need_approval,
        )

    if verification.status == VerificationStatus.INSUFFICIENT_EVIDENCE or not verified_facts:
        summary = (
            "Restricted diagnostic probe requires explicit human approval before continuing."
            if need_approval
            else "Insufficient verified evidence to diagnose a network fault."
        )
        approval_actions = (
            ("Review and approve the restricted diagnostic probe to gather missing evidence.",)
            if need_approval
            else ("Run authorized passive interface, route, DNS, or TCP checks to gather data.",)
        )
        return FullDecision(
            incident_summary=summary,
            observed_symptoms=verified_symptoms,
            confirmed_facts=verified_facts,
            suspected_root_causes=(),
            alternative_explanations=tuple(x[:512] for x in analysis.alternative_explanations),
            supporting_evidence_ids=supporting_ids,
            contradicting_evidence=contradictions,
            confidence_estimate=0.0,
            severity=Severity.WARNING if need_approval else Severity.INFO,
            recommended_actions=approval_actions,
            missing_information=missing_tuple,
            verification_status=VerificationStatus.INSUFFICIENT_EVIDENCE,
            human_approval_required=need_approval,
        )

    # VerificationStatus.OBSERVATIONS_VERIFIED
    has_critical = any(f.severity == Severity.CRITICAL for f in verification.verified_findings)
    if kept_hypotheses:
        top = kept_hypotheses[0]
        summary = (top.explanation.rstrip(".") + ".")[:512]
        confidence = top.confidence
        severity = Severity.CRITICAL if has_critical else Severity.WARNING
        actions_list = list(dict.fromkeys(h.action for h in kept_hypotheses))
    else:
        summary = (
            f"No network fault established across {len(verified_facts)} verified observation(s) "
            f"for {intent.value}."
        )[:512]
        confidence = 0.5 if need_approval else 0.85
        severity = (
            Severity.CRITICAL
            if has_critical
            else (Severity.WARNING if need_approval else Severity.INFO)
        )
        actions_list = (
            ["Approve pending restricted probe if deeper verification is required."]
            if need_approval
            else ["No remediation required; continue passive baseline monitoring."]
        )

    if need_approval:
        approval_action = "Review and approve pending restricted diagnostic probe."
        if approval_action not in actions_list:
            actions_list.append(approval_action)

    # Remove contradicting evidence from global supporting list if any residual exists.
    final_hypotheses: tuple[HypothesisRecord, ...] = kept_hypotheses
    return FullDecision(
        incident_summary=summary,
        observed_symptoms=verified_symptoms,
        confirmed_facts=verified_facts,
        suspected_root_causes=final_hypotheses,
        alternative_explanations=tuple(x[:512] for x in analysis.alternative_explanations),
        supporting_evidence_ids=supporting_ids,
        contradicting_evidence=contradictions,
        confidence_estimate=round(confidence, 2),
        severity=severity,
        recommended_actions=tuple(a[:512] for a in actions_list),
        missing_information=missing_tuple,
        verification_status=VerificationStatus.OBSERVATIONS_VERIFIED,
        human_approval_required=need_approval,
    )
