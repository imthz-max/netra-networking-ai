"""Verify specialist claims against measurements before reporting them."""

from collections import defaultdict
from uuid import UUID

from netra.specialists import Fact, Finding, analyze
from netra.tools.contracts import Evidence, Metrics, Tool


def _findings(tool: Tool, m: Metrics) -> tuple[Finding, ...]:
    """Derive the outcome first, followed by any required secondary facts."""
    match tool:
        case Tool.INTERFACES:
            state = Finding.INTERFACE_UP if m.interfaces_up else Finding.NO_INTERFACES
            return state, Finding.COUNTERS
        case Tool.ROUTE:
            return (Finding.DEFAULT_ROUTE if m.default_route else Finding.NO_DEFAULT_ROUTE,)
        case Tool.DNS:
            if not m.resolved:
                return (Finding.NO_ANSWER,)
            if m.dns_ms is not None and m.dns_ms >= 500:
                return Finding.RESOLVED, Finding.SLOW_LOOKUP
            return (Finding.RESOLVED,)
        case Tool.TCP:
            if not m.connected:
                return (Finding.REFUSED,)
            if m.latency_ms is not None and m.latency_ms >= 250:
                return Finding.CONNECTED, Finding.SLOW_CONNECT
            return (Finding.CONNECTED,)


def verify(evidence: tuple[Evidence, ...], facts: tuple[Fact, ...]) -> tuple[UUID, ...]:
    """Reject unsupported claims and return conflicting IDs in observation order."""
    # Pydantic model_copy(update=...) can bypass validation, including nested metrics.
    evidence = tuple(Evidence.model_validate(item.model_dump()) for item in evidence)
    facts = tuple(Fact.model_validate(vars(fact)) for fact in facts)
    if len({item.id for item in evidence}) != len(evidence):
        raise ValueError("Duplicate evidence ID")
    if len({item.simulated for item in evidence}) > 1:
        raise ValueError("Simulated and live evidence cannot be combined")

    required: set[tuple[UUID, Finding]] = set()
    outcomes: defaultdict[Tool, set[Finding]] = defaultdict(set)
    for record in evidence:
        if record.metrics is None:
            continue
        findings = _findings(record.tool, record.metrics)
        required.update((record.id, finding) for finding in findings)
        outcomes[record.tool].add(findings[0])

    claims = {(fact.evidence_id, fact.finding) for fact in facts}
    if len(claims) != len(facts) or claims != required:
        raise ValueError("Missing, repeated or unsupported findings")
    # Only use specialist formatting after checking every ID and finding independently.
    if set(facts) != set(analyze(evidence)):
        raise ValueError("Observation text does not match measured evidence")
    return tuple(
        item.id for item in evidence if item.status == "ok" and len(outcomes[item.tool]) > 1
    )
