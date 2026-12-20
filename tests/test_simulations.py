from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from netra.config import Settings
from netra.investigation import Stage
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.service import Service
from netra.simulations import Scenario, Simulation
from netra.specialists import Finding
from netra.tools.contracts import Tool
from netra.tools.executor import Executor

BASE = {Finding.INTERFACE_UP, Finding.COUNTERS, Finding.DEFAULT_ROUTE}
HEALTHY = BASE | {Finding.CONNECTED, Finding.RESOLVED}
EXPECTED = {
    Scenario.DNS_FAILURE: BASE | {Finding.NO_ANSWER, Finding.CONNECTED},
    Scenario.SERVICE_REFUSED: BASE | {Finding.RESOLVED, Finding.REFUSED},
    Scenario.SLOW_LOOKUP: HEALTHY | {Finding.SLOW_LOOKUP},
    Scenario.OFFLINE: {Finding.NO_INTERFACES, Finding.COUNTERS, Finding.NO_DEFAULT_ROUTE},
    Scenario.HEALTHY: HEALTHY,
    Scenario.HIGH_LATENCY: HEALTHY | {Finding.SLOW_CONNECT},
    Scenario.MULTIPLE: BASE | {Finding.NO_ANSWER, Finding.REFUSED},
    Scenario.TOOL_FAILURE: set[Finding](),
    Scenario.DNS_TIMEOUT: BASE | {Finding.CONNECTED},
}


@pytest.mark.parametrize("scenario", list(Scenario))
async def test_simulated_report(scenario: Scenario, tmp_path: Path) -> None:
    with (
        closing(Service(Settings(), tmp_path)) as service,
        patch.object(Gateway, "classify", side_effect=AssertionError) as classify,
        patch.object(Executor, "execute", side_effect=AssertionError) as execute,
    ):
        report = await service.investigate(Intent.OVERVIEW, simulation=Simulation(scenario))
        classify.assert_not_called()
        execute.assert_not_called()
        observations = report.observations
        assert observations.simulated and all(e.simulated for e in observations.evidence)
        assert report.trace[-1].stage == Stage.COMPLETED
        assert {f.finding for f in report.decision.facts} == EXPECTED[scenario]
        assert service.store.get(observations.investigation_id) == report
        if scenario in (Scenario.TOOL_FAILURE, Scenario.DNS_TIMEOUT):
            assert report.decision.verification == "insufficient_evidence"
            assert report.decision.missing
        else:
            assert report.decision.verification == "observations_verified"
        if scenario == Scenario.DNS_TIMEOUT:
            dns = next(item for item in observations.evidence if item.tool == Tool.DNS)
            assert dns.status == "timeout" and dns.metrics is None
        if scenario == Scenario.OFFLINE:
            assert report.decision.severity == "critical"
        if scenario == Scenario.MULTIPLE:
            assert len(report.decision.hypotheses) == 2
        for record in observations.evidence:
            repeat = await Simulation(scenario).execute(record.tool)
            assert (repeat.status, repeat.metrics) == (record.status, record.metrics)
