"""Reproducible legacy synthetic measurements with fresh evidence IDs for each run."""

from enum import StrEnum, auto

from netra.tools.contracts import Evidence, Metrics, Tool


class Scenario(StrEnum):
    DNS_FAILURE = auto()
    SERVICE_REFUSED = auto()
    SLOW_LOOKUP = auto()
    OFFLINE = auto()
    HEALTHY = auto()
    HIGH_LATENCY = auto()
    MULTIPLE = auto()
    TOOL_FAILURE = auto()
    DNS_TIMEOUT = auto()


class Simulation:
    def __init__(self, scenario: Scenario) -> None:
        self.scenario = Scenario(scenario)

    async def execute(self, tool: Tool) -> Evidence:
        scenario = self.scenario
        offline = scenario == Scenario.OFFLINE
        if scenario == Scenario.TOOL_FAILURE or (offline and tool in (Tool.DNS, Tool.TCP)):
            return Evidence(tool=tool, simulated=True, status="unavailable")
        if scenario == Scenario.DNS_TIMEOUT and tool == Tool.DNS:
            return Evidence(tool=tool, simulated=True, status="timeout")

        match tool:
            case Tool.INTERFACES:
                metrics = Metrics(
                    interfaces_total=3,
                    interfaces_up=0 if offline else 2,
                    bytes_sent=0 if offline else 125_000,
                    bytes_received=0 if offline else 840_000,
                )
            case Tool.ROUTE:
                metrics = Metrics(default_route=not offline)
            case Tool.DNS:
                metrics = Metrics(
                    resolved=scenario not in (Scenario.DNS_FAILURE, Scenario.MULTIPLE),
                    dns_ms=820.0 if scenario == Scenario.SLOW_LOOKUP else 18.0,
                )
            case Tool.TCP:
                metrics = Metrics(
                    connected=scenario not in (Scenario.SERVICE_REFUSED, Scenario.MULTIPLE),
                    latency_ms=420.0 if scenario == Scenario.HIGH_LATENCY else 11.0,
                )
        return Evidence(tool=tool, simulated=True, status="ok", metrics=metrics)
