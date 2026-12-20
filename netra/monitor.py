"""Local, opt-in monitoring. No model invocation or unsolicited alert delivery."""

import asyncio
from collections.abc import AsyncGenerator
from uuid import UUID

from netra.baseline import Baseline
from netra.config import Contract
from netra.investigation import Report
from netra.llm.contracts import Intent
from netra.service import Service
from netra.tools.contracts import Evidence, Tool
from netra.traffic import rate, unexpected_route_loss


class Sample(Contract):
    investigation_id: UUID
    simulated: bool
    bits_per_second: float | None
    baseline_bps: float | None
    new_alerts: tuple[str, ...]


class Monitor:
    def __init__(self) -> None:
        self._previous: dict[Tool, Evidence] = {}
        self._active: set[str] = set()
        self._baseline = Baseline()
        self._simulated: bool | None = None

    def observe(self, report: Report) -> Sample:
        observation = report.observations
        if self._simulated is not None and self._simulated != observation.simulated:
            raise ValueError("Use a separate monitor for simulation")
        self._simulated = observation.simulated
        current = {item.tool: item for item in observation.evidence}
        alerts = {h.explanation for h in report.decision.hypotheses}
        baseline = self._baseline.median
        bps = None
        if Tool.INTERFACES in current and Tool.INTERFACES in self._previous:
            bps = rate(self._previous[Tool.INTERFACES], current[Tool.INTERFACES])
            if bps is not None and self._baseline.observe(bps):
                alerts.add("Aggregate traffic exceeds its recent baseline")
        if (
            Tool.ROUTE in current
            and Tool.ROUTE in self._previous
            and unexpected_route_loss(self._previous[Tool.ROUTE], current[Tool.ROUTE])
        ):
            alerts.add("The previously observed IPv4 default route disappeared")
        new = tuple(sorted(alerts - self._active))
        self._active = alerts
        self._previous = current
        return Sample(
            investigation_id=observation.investigation_id,
            simulated=observation.simulated,
            bits_per_second=bps,
            baseline_bps=baseline,
            new_alerts=new,
        )


async def monitor(service: Service) -> AsyncGenerator[Sample, None]:
    detector = Monitor()
    while True:
        yield detector.observe(await service.investigate(Intent.OVERVIEW))
        await asyncio.sleep(service.gateway.settings.monitor_seconds)
