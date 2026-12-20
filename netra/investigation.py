"""Bounded supervisor. Only the executor knows how to access configured targets."""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum, auto
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, model_validator

from netra.config import Contract
from netra.decision import Decision, decide
from netra.llm.contracts import Intent, Route
from netra.llm.gateway import Gateway
from netra.planner import Plan, plan
from netra.specialists import analyze
from netra.tools.contracts import Evidence, Tool


class Runner(Protocol):
    async def execute(self, tool: Tool) -> Evidence: ...


class Stage(StrEnum):
    PLANNING = auto()
    EXECUTING = auto()
    ANALYZING = auto()
    VERIFYING = auto()
    REPORTING = auto()
    COMPLETED = auto()
    CANCELLED = auto()
    FAILED = auto()


class Update(Contract):
    investigation_id: UUID
    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    stage: Stage
    evidence_ids: tuple[UUID, ...] = ()


class Observations(Contract):
    investigation_id: UUID
    route: Route
    plan: Plan
    evidence: tuple[Evidence, ...]
    simulated: bool

    @model_validator(mode="after")
    def consistent(self) -> "Observations":
        if self.plan.intent != self.route.intent:
            raise ValueError("Objective changed after planning")
        if tuple(e.tool for e in self.evidence) != self.plan.tools:
            raise ValueError("Unexpected or missing task results")
        if len({e.id for e in self.evidence}) != len(self.evidence):
            raise ValueError("Duplicate evidence reference")
        if any(e.simulated != self.simulated for e in self.evidence):
            raise ValueError("Simulated and live observations cannot be mixed")
        return self


class Report(Contract):
    observations: Observations
    decision: Decision
    trace: tuple[Update, ...]


class Investigation:
    """One-shot lifecycle with an optional event sink for status and recovery."""

    def __init__(
        self,
        gateway: Gateway,
        tools: Runner,
        *,
        simulated: bool = False,
        publish: Callable[[Update], None] | None = None,
    ) -> None:
        self.id = uuid4()
        self._gateway = gateway
        self._tools = tools
        self._simulated = simulated
        self._publish = publish
        self._events: list[Update] = []

    @property
    def trace(self) -> tuple[Update, ...]:
        return tuple(self._events)

    def _emit(self, stage: Stage, evidence: tuple[Evidence, ...] = ()) -> None:
        update = Update(
            investigation_id=self.id, stage=stage, evidence_ids=tuple(item.id for item in evidence)
        )
        self._events.append(update)
        if self._publish is not None:
            self._publish(update)

    async def collect(self, objective: str | Intent) -> Observations:
        if self._events:
            raise RuntimeError("An investigation cannot be restarted")
        self._emit(Stage.PLANNING)
        try:
            async with asyncio.timeout(self._gateway.settings.timeout_seconds + 5):
                # Automatic monitoring has a fixed objective and never calls an LLM.
                if isinstance(objective, Intent):
                    route = Route(intent=objective, engine="python", elapsed_ms=0)
                else:
                    route = await self._gateway.classify(objective)
                steps = plan(route.intent)
                self._emit(Stage.EXECUTING)
                async with asyncio.TaskGroup() as group:
                    jobs = [group.create_task(self._tools.execute(tool)) for tool in steps.tools]
                evidence = tuple(job.result() for job in jobs)
                snapshot = Observations(
                    investigation_id=self.id,
                    route=route,
                    plan=steps,
                    evidence=evidence,
                    simulated=self._simulated,
                )
                self._emit(Stage.ANALYZING, evidence)
                return snapshot
        except asyncio.CancelledError:
            self._emit(Stage.CANCELLED)
            raise
        except Exception:
            self._emit(Stage.FAILED)
            raise

    async def run(self, objective: str | Intent) -> Report:
        observations = await self.collect(objective)
        try:
            facts = analyze(observations.evidence)
            self._emit(Stage.VERIFYING)
            decision = decide(observations.route.intent, observations.evidence, facts)
            self._emit(Stage.REPORTING)
            self._emit(Stage.COMPLETED)
            return Report(observations=observations, decision=decision, trace=self.trace)
        except Exception:
            self._emit(Stage.FAILED)
            raise
