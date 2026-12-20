"""Shared specialist output contracts and evidence-gating base class."""

from collections.abc import Mapping
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from netra.agents.base import AgentContext, BaseAgent
from netra.config import Contract
from netra.schemas.agents import AgentMessage, AgentRole, MessageType
from netra.schemas.common import Severity
from netra.schemas.network import TopologyGraph
from netra.tools.contracts import ToolResult


class SpecialistFinding(Contract):
    finding_id: UUID = Field(default_factory=uuid4)
    specialist: AgentRole
    code: str = Field(min_length=1, max_length=64)
    severity: Severity
    statement: str = Field(min_length=1, max_length=512)
    evidence_ids: tuple[UUID, ...] = ()
    observed: bool = True

    @model_validator(mode="after")
    def require_evidence_when_observed(self) -> "SpecialistFinding":
        if self.observed and not self.evidence_ids:
            raise ValueError("Observed specialist findings must cite supporting evidence IDs")
        return self


class SpecialistReport(Contract):
    specialist: AgentRole
    findings: tuple[SpecialistFinding, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    recommended_tools: tuple[str, ...] = ()
    topology: TopologyGraph | None = None
    metrics_summary: dict[str, str | int | float | bool] = Field(default_factory=dict)


class SpecialistAgent(BaseAgent):
    """Base class ensuring failed/denied tools yield missing evidence, never facts."""

    @staticmethod
    def latest_ok(results: tuple[ToolResult, ...], tool_name: str) -> ToolResult | None:
        for item in reversed(results):
            if item.tool == tool_name and item.status == "ok" and item.data is not None:
                return item
        return None

    @staticmethod
    def all_ok(results: tuple[ToolResult, ...], tool_name: str) -> tuple[ToolResult, ...]:
        return tuple(
            item
            for item in results
            if item.tool == tool_name and item.status == "ok" and item.data is not None
        )

    @staticmethod
    def collect_missing(results: tuple[ToolResult, ...], relevant_tools: set[str]) -> list[str]:
        missing: list[str] = []
        for item in results:
            if item.tool in relevant_tools and item.status != "ok":
                missing.append(f"{item.tool} check was {item.status.replace('_', ' ')}.")
        return missing

    @staticmethod
    def get_int(data: Mapping[str, object], key: str, default: int = 0) -> int:
        val = data.get(key)
        if isinstance(val, bool):
            return int(val)
        if isinstance(val, int):
            return val
        if isinstance(val, float):
            return int(val)
        return default

    @staticmethod
    def get_float(data: Mapping[str, object], key: str, default: float = 0.0) -> float:
        val = data.get(key)
        if isinstance(val, int | float) and not isinstance(val, bool):
            return float(val)
        return default

    @staticmethod
    def get_dict(data: Mapping[str, object], key: str) -> dict[str, object]:
        val = data.get(key)
        return val if isinstance(val, dict) else {}

    @staticmethod
    def get_list(data: Mapping[str, object], key: str) -> list[object]:
        val = data.get(key)
        return val if isinstance(val, list) else []

    def analyze_results(self, results: tuple[ToolResult, ...]) -> SpecialistReport:
        raise NotImplementedError

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]:
        report = self.analyze_results(context.evidence)
        cited: list[UUID] = []
        for finding in report.findings:
            for ev_id in finding.evidence_ids:
                if ev_id not in cited:
                    cited.append(ev_id)
        summary = (
            report.findings[0].statement
            if report.findings
            else (report.missing_evidence[0] if report.missing_evidence else "No findings")
        )
        reply = self.build_message(
            investigation_id=context.investigation_id,
            correlation_id=context.correlation_id,
            recipient=AgentRole.ROOT_CAUSE,
            message_type=MessageType.EVIDENCE_UPDATE,
            task_id=message.task_id,
            evidence_ids=tuple(cited),
            payload={
                "specialist": self.role.value,
                "finding_count": len(report.findings),
                "missing_count": len(report.missing_evidence),
                "summary": summary,
            },
            status="ok",
        )
        return (reply,)
