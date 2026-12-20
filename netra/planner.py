"""Independent probes in stable reporting order. Execution still requires permission."""

from types import MappingProxyType
from typing import Self

from pydantic import model_validator

from netra.config import Contract
from netra.llm.contracts import Intent
from netra.tools.contracts import REGISTRY, Tool

_PASSIVE = (Tool.INTERFACES, Tool.ROUTE)
_HEALTH = (*_PASSIVE, Tool.DNS, Tool.TCP)
_PLANS: MappingProxyType[Intent, tuple[Tool, ...]] = MappingProxyType(
    {
        Intent.UNKNOWN: (),
        Intent.TRAFFIC: (Tool.INTERFACES,),
        Intent.DISCOVERY: _PASSIVE,
        Intent.SECURITY: _PASSIVE,
        Intent.DNS: _HEALTH,
        Intent.CONNECTIVITY: _HEALTH,
        Intent.PERFORMANCE: _HEALTH,
        Intent.OVERVIEW: _HEALTH,
    }
)


class Plan(Contract):
    intent: Intent
    tools: tuple[Tool, ...]

    @model_validator(mode="after")
    def canonical(self) -> Self:
        if self.tools != _PLANS[self.intent]:
            raise ValueError("Tools must match the fixed plan for this intent")
        return self

    def expected(self) -> dict[Tool, str]:
        return {tool: REGISTRY[tool].description for tool in self.tools}


def plan(intent: Intent) -> Plan:
    return Plan(intent=intent, tools=_PLANS[intent])
