"""Layer 2 Planning Agent: structured dependency plans and bounded replanning."""

from uuid import UUID

from pydantic import Field

from netra.agents.base import AgentContext, BaseAgent
from netra.config import Contract, Settings
from netra.llm.contracts import Intent
from netra.schemas.agents import AgentMessage, AgentRole, MessageType, PlanStep, StructuredPlan
from netra.tools.contracts import ToolResult
from netra.tools.registry import ToolName


class PlanBundle(Contract):
    plan: StructuredPlan
    step_params: dict[UUID, dict[str, object]] = Field(default_factory=dict)


class PlannerAgent(BaseAgent):
    """Produces validated JSON diagnostic plans with task dependencies and parameters."""

    def __init__(self, settings: Settings) -> None:
        super().__init__(AgentRole.PLANNER)
        self._settings = settings

    def build_plan(
        self,
        *,
        investigation_id: UUID,
        intent: Intent,
        iteration: int = 1,
        prior_results: tuple[ToolResult, ...] = (),
        requested_tools: tuple[str, ...] = (),
        allow_repeat: bool = False,
    ) -> PlanBundle:
        if intent == Intent.UNKNOWN:
            return PlanBundle(
                plan=StructuredPlan(
                    investigation_id=investigation_id,
                    intent=intent.value,
                    iteration=iteration,
                    steps=(),
                )
            )
        if iteration > 1 and prior_results:
            return self._build_replan(
                investigation_id=investigation_id,
                intent=intent,
                iteration=iteration,
                prior_results=prior_results,
                requested_tools=requested_tools,
                allow_repeat=allow_repeat,
            )

        steps: list[PlanStep] = []
        params: dict[UUID, dict[str, object]] = {}

        if intent == Intent.TRAFFIC:
            iface_step = PlanStep(
                tool_name=ToolName.INTERFACES.value,
                priority=1,
                expected_evidence="Non-loopback interface counters, errors, and drops",
            )
            sock_step = PlanStep(
                tool_name=ToolName.SOCKETS.value,
                priority=2,
                depends_on=(iface_step.task_id,),
                expected_evidence="Local inet socket summary",
            )
            steps.extend([iface_step, sock_step])
            return PlanBundle(
                plan=StructuredPlan(
                    investigation_id=investigation_id,
                    intent=intent.value,
                    iteration=iteration,
                    steps=tuple(steps),
                ),
                step_params=params,
            )

        iface_step = PlanStep(
            tool_name=ToolName.INTERFACES.value,
            priority=1,
            expected_evidence="Active non-loopback interfaces and byte counters",
        )
        route_step = PlanStep(
            tool_name=ToolName.ROUTE.value,
            priority=1,
            expected_evidence="Default IPv4 gateway and routing table",
        )
        steps.extend([iface_step, route_step])

        if intent in {Intent.DISCOVERY, Intent.SECURITY, Intent.OVERVIEW}:
            arp_step = PlanStep(
                tool_name=ToolName.ARP.value,
                priority=2,
                depends_on=(iface_step.task_id, route_step.task_id),
                expected_evidence="Observed local ARP neighbor entries",
            )
            steps.append(arp_step)

        if intent in {Intent.SECURITY, Intent.OVERVIEW}:
            sock_step = PlanStep(
                tool_name=ToolName.SOCKETS.value,
                priority=2,
                depends_on=(iface_step.task_id,),
                expected_evidence="Local socket state summary",
            )
            steps.append(sock_step)

        if intent in {Intent.DNS, Intent.CONNECTIVITY, Intent.PERFORMANCE, Intent.OVERVIEW}:
            if self._settings.targets.dns_name:
                dns_step = PlanStep(
                    tool_name=ToolName.DNS.value,
                    priority=2,
                    depends_on=(route_step.task_id,),
                    expected_evidence="System resolver response and timing",
                    target_ref=self._settings.targets.dns_name,
                )
                steps.append(dns_step)
                params[dns_step.task_id] = {"hostname": self._settings.targets.dns_name}

            if self._settings.targets.service_ip and self._settings.targets.service_port:
                tcp_step = PlanStep(
                    tool_name=ToolName.TCP.value,
                    priority=2,
                    depends_on=(route_step.task_id,),
                    expected_evidence="TCP handshake connectivity and latency",
                    target_ref=self._settings.targets.service_ip,
                )
                steps.append(tcp_step)
                params[tcp_step.task_id] = {
                    "host": self._settings.targets.service_ip,
                    "port": self._settings.targets.service_port,
                }

        return PlanBundle(
            plan=StructuredPlan(
                investigation_id=investigation_id,
                intent=intent.value,
                iteration=iteration,
                steps=tuple(steps),
            ),
            step_params=params,
        )

    def _build_replan(
        self,
        *,
        investigation_id: UUID,
        intent: Intent,
        iteration: int,
        prior_results: tuple[ToolResult, ...],
        requested_tools: tuple[str, ...] = (),
        allow_repeat: bool = False,
    ) -> PlanBundle:
        steps: list[PlanStep] = []
        params: dict[UUID, dict[str, object]] = {}
        tool_counts: dict[str, int] = {}
        for rec in prior_results:
            tool_counts[rec.tool] = tool_counts.get(rec.tool, 0) + 1
        scheduled_tools: set[str] = set()

        def can_schedule(tool_name: str) -> bool:
            if tool_name in scheduled_tools:
                return False
            count = tool_counts.get(tool_name, 0)
            return count < (2 if allow_repeat else 1)

        route_ok = next((r for r in prior_results if r.tool == "route" and r.status == "ok"), None)
        gw_ip: str | None = None
        if route_ok and route_ok.data and isinstance(route_ok.data.get("gateway_ip"), str):
            gw_ip = str(route_ok.data["gateway_ip"])

        if (
            gw_ip
            and can_schedule(ToolName.PING.value)
            and gw_ip in self._settings.authorization.allowed_hosts
        ):
            ping_step = PlanStep(
                tool_name=ToolName.PING.value,
                priority=1,
                expected_evidence="Authorized gateway RTT and packet loss",
                target_ref=gw_ip,
            )
            steps.append(ping_step)
            params[ping_step.task_id] = {"target": gw_ip, "count": 3, "timeout_s": 2}
            scheduled_tools.add(ToolName.PING.value)

        dns_res = next((r for r in prior_results if r.tool == "dns" and r.status == "ok"), None)
        if (
            dns_res
            and dns_res.data
            and dns_res.data.get("resolved") is False
            and can_schedule(ToolName.DNS_COMPARE.value)
            and self._settings.targets.dns_name
            and self._settings.authorization.allowed_resolvers
        ):
            cmp_step = PlanStep(
                tool_name=ToolName.DNS_COMPARE.value,
                priority=1,
                expected_evidence="Multi-resolver DNS consistency check",
                target_ref=self._settings.targets.dns_name,
            )
            steps.append(cmp_step)
            params[cmp_step.task_id] = {
                "hostname": self._settings.targets.dns_name,
                "resolvers": list(self._settings.authorization.allowed_resolvers[:4]),
            }
            scheduled_tools.add(ToolName.DNS_COMPARE.value)

        for req_tool in requested_tools:
            if not can_schedule(req_tool):
                continue
            if req_tool == ToolName.DNS.value and self._settings.targets.dns_name:
                step = PlanStep(
                    tool_name=ToolName.DNS.value,
                    priority=1,
                    expected_evidence="Repeat authorized DNS resolution check",
                    target_ref=self._settings.targets.dns_name,
                )
                steps.append(step)
                params[step.task_id] = {"hostname": self._settings.targets.dns_name}
                scheduled_tools.add(req_tool)
            elif (
                req_tool == ToolName.TCP.value
                and self._settings.targets.service_ip
                and self._settings.targets.service_port
            ):
                step = PlanStep(
                    tool_name=ToolName.TCP.value,
                    priority=1,
                    expected_evidence="Repeat authorized TCP connectivity check",
                    target_ref=self._settings.targets.service_ip,
                )
                steps.append(step)
                params[step.task_id] = {
                    "host": self._settings.targets.service_ip,
                    "port": self._settings.targets.service_port,
                }
                scheduled_tools.add(req_tool)
            elif req_tool == ToolName.TRACEROUTE.value:
                target = gw_ip or self._settings.targets.service_ip
                if target and target in self._settings.authorization.allowed_hosts:
                    step = PlanStep(
                        tool_name=ToolName.TRACEROUTE.value,
                        priority=2,
                        expected_evidence="Authorized path hop inspection",
                        target_ref=target,
                    )
                    steps.append(step)
                    params[step.task_id] = {"target": target, "max_hops": 15}
                    scheduled_tools.add(req_tool)
            elif req_tool in {ToolName.INTERFACES.value, ToolName.ROUTE.value}:
                step = PlanStep(
                    tool_name=req_tool,
                    priority=1,
                    expected_evidence=f"Verify conflicting {req_tool} reading",
                )
                steps.append(step)
                scheduled_tools.add(req_tool)
            elif req_tool in {ToolName.ARP.value, ToolName.SOCKETS.value} and allow_repeat:
                step = PlanStep(
                    tool_name=req_tool,
                    priority=2,
                    expected_evidence=f"Follow-up authorized {req_tool} check",
                )
                steps.append(step)
                scheduled_tools.add(req_tool)

        return PlanBundle(
            plan=StructuredPlan(
                investigation_id=investigation_id,
                intent=intent.value,
                iteration=iteration,
                steps=tuple(steps),
            ),
            step_params=params,
        )

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]:
        intent = Intent(str(message.payload.get("intent") or Intent.OVERVIEW.value))
        bundle = self.build_plan(
            investigation_id=context.investigation_id,
            intent=intent,
            iteration=context.iteration,
            prior_results=context.evidence,
        )
        reply = self.build_message(
            investigation_id=context.investigation_id,
            correlation_id=context.correlation_id,
            recipient=AgentRole.SUPERVISOR,
            message_type=MessageType.TASK_RESULT,
            task_id=message.task_id,
            payload={
                "intent": intent.value,
                "iteration": bundle.plan.iteration,
                "step_count": len(bundle.plan.steps),
            },
            status="ok",
        )
        return (reply,)
