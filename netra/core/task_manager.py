"""Dependency-aware DAG task scheduler with bounded parallelism and retry policies."""

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from uuid import UUID

from pydantic import Field

from netra.config import Contract
from netra.schemas.agents import PlanStep, StructuredPlan
from netra.tools.contracts import ToolResult
from netra.tools.registry import ToolName


class RetryPolicy(Contract):
    max_retries: int = Field(default=1, ge=0, le=3)
    backoff_seconds: float = Field(default=0.1, ge=0.0, le=5.0)
    retryable_statuses: tuple[str, ...] = ("timeout", "unavailable")


type StepRunner = Callable[[ToolName, Mapping[str, object], UUID | None], Awaitable[ToolResult]]


class TaskExecutionRecord(Contract):
    step: PlanStep
    result: ToolResult
    attempts: int = Field(ge=1)


class TaskManager:
    """Executes StructuredPlan steps in dependency waves with bounded concurrency."""

    def __init__(
        self,
        *,
        max_concurrency: int = 4,
        retry_policy: RetryPolicy | None = None,
    ) -> None:
        self._max_concurrency = max(1, max_concurrency)
        self._retry_policy = retry_policy or RetryPolicy()

    @staticmethod
    def validate_dag(steps: tuple[PlanStep, ...]) -> None:
        by_id = {step.task_id: step for step in steps}
        if len(by_id) != len(steps):
            raise ValueError("Duplicate task_id in StructuredPlan")
        visiting: set[UUID] = set()
        visited: set[UUID] = set()

        def visit(node: UUID) -> None:
            if node in visited:
                return
            if node in visiting:
                raise ValueError("Cycle detected in StructuredPlan task dependencies")
            visiting.add(node)
            step = by_id[node]
            for dep in step.depends_on:
                if dep not in by_id:
                    raise ValueError(f"Unknown task dependency: {dep}")
                visit(dep)
            visiting.remove(node)
            visited.add(node)

        for task_id in by_id:
            visit(task_id)

    async def execute_plan(
        self,
        plan: StructuredPlan,
        runner: StepRunner,
        *,
        step_params: Mapping[UUID, Mapping[str, object]] | None = None,
        approvals: Mapping[UUID, UUID] | None = None,
    ) -> tuple[TaskExecutionRecord, ...]:
        if not plan.steps:
            return ()
        self.validate_dag(plan.steps)
        remaining = {step.task_id: step for step in plan.steps}
        completed: dict[UUID, TaskExecutionRecord] = {}
        semaphore = asyncio.Semaphore(self._max_concurrency)

        while remaining:
            ready = [
                step
                for step in remaining.values()
                if all(dep in completed for dep in step.depends_on)
            ]
            ready.sort(key=lambda s: s.priority)
            if not ready:
                raise ValueError("Unresolvable dependency deadlock in StructuredPlan")

            async def _run_step(step: PlanStep) -> TaskExecutionRecord:
                # If any dependency was explicitly denied or rejected, propagate denial safely.
                failed_deps = [
                    completed[dep].result.status
                    for dep in step.depends_on
                    if completed[dep].result.status in {"denied", "approval_required"}
                ]
                if failed_deps:
                    return TaskExecutionRecord(
                        step=step,
                        result=ToolResult(
                            tool=step.tool_name,
                            status=failed_deps[0],
                            error="Upstream dependency was not authorized",
                        ),
                        attempts=1,
                    )
                params = dict((step_params or {}).get(step.task_id, {}))
                if step.target_ref and not params:
                    if step.tool_name == ToolName.DNS.value:
                        params["hostname"] = step.target_ref
                    elif step.tool_name == ToolName.NMAP_DISCOVERY.value:
                        params["subnet"] = step.target_ref
                    elif step.tool_name in {
                        ToolName.PING.value,
                        ToolName.TRACEROUTE.value,
                        ToolName.SCAPY_CAPTURE.value,
                        ToolName.SNMP_READ.value,
                        ToolName.NETMIKO_READ.value,
                        ToolName.IPERF3_TEST.value,
                    }:
                        params["target"] = step.target_ref
                approval_id = (approvals or {}).get(step.task_id)
                attempts = 0
                async with semaphore:
                    while True:
                        attempts += 1
                        result = await runner(ToolName(step.tool_name), params, approval_id)
                        if (
                            result.status not in self._retry_policy.retryable_statuses
                            or attempts > self._retry_policy.max_retries
                        ):
                            return TaskExecutionRecord(step=step, result=result, attempts=attempts)
                        await asyncio.sleep(self._retry_policy.backoff_seconds)

            async with asyncio.TaskGroup() as group:
                tasks = [group.create_task(_run_step(step)) for step in ready]

            for task in tasks:
                record = task.result()
                completed[record.step.task_id] = record
                del remaining[record.step.task_id]

        order = {step.task_id: idx for idx, step in enumerate(plan.steps)}
        return tuple(sorted(completed.values(), key=lambda r: order[r.step.task_id]))
