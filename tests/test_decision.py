from pathlib import Path

import pytest

from netra.config import Settings
from netra.decision import decide
from netra.investigation import Investigation, Report, Stage
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.specialists import analyze
from netra.tools.contracts import Evidence, Metrics, Tool


class Faults:
    async def execute(self, tool: Tool) -> Evidence:
        data = {
            Tool.DNS: Metrics(resolved=False, dns_ms=10),
            Tool.ROUTE: Metrics(default_route=False),
            Tool.INTERFACES: Metrics(
                interfaces_up=1, interfaces_total=1, bytes_received=5, bytes_sent=0
            ),
            Tool.TCP: Metrics(connected=True, latency_ms=2),
        }
        return Evidence(tool=tool, status="ok", metrics=data[tool], simulated=True)


async def test_end_to_end_decision(tmp_path: Path) -> None:
    job = Investigation(Gateway(Settings(), data_dir=tmp_path), Faults(), simulated=True)
    report = await job.run("Can I reach the gateway?")
    assert Report.model_validate_json(report.model_dump_json()) == report
    assert [update.stage for update in report.trace] == [
        Stage.PLANNING,
        Stage.EXECUTING,
        Stage.ANALYZING,
        Stage.VERIFYING,
        Stage.REPORTING,
        Stage.COMPLETED,
    ]
    assert report.observations.simulated
    assert len(report.decision.hypotheses) == 2
    assert report.decision.verification == "observations_verified"
    ids = {item.id for item in report.observations.evidence}
    assert all(set(h.supporting_ids) <= ids for h in report.decision.hypotheses)
    assert not report.decision.contradicting_ids


def test_reject_invented_claim_and_withhold_on_conflict() -> None:
    items = tuple(
        Evidence(
            tool=Tool.DNS, metrics=Metrics(resolved=value, dns_ms=1), simulated=True, status="ok"
        )
        for value in (False, True)
    )
    with pytest.raises(ValueError):
        decide(Intent.DNS, items[:1], analyze(items))
    result = decide(Intent.DNS, items, analyze(items))
    assert result.verification == "conflicting_evidence"
    assert not result.hypotheses and len(result.contradicting_ids) == 2


def test_unavailable_is_not_a_fault() -> None:
    data = tuple(Evidence(tool=t, status="denied") for t in Tool)
    result = decide(Intent.PERFORMANCE, data, ())
    assert result.verification == "insufficient_evidence"
    assert not result.hypotheses and result.missing
