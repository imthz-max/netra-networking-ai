"""Layer 1 Supervisor Agent: intent triage, specialist selection, and budget/loop guard."""

from pydantic import Field

from netra.agents.base import AgentContext, BaseAgent
from netra.config import Contract
from netra.llm.contracts import Intent, Route
from netra.llm.gateway import Gateway
from netra.schemas.agents import AgentMessage, AgentRole, MessageType
from netra.tools.contracts import ToolResult

_SPECIALISTS_BY_INTENT: dict[Intent, tuple[AgentRole, ...]] = {
    Intent.UNKNOWN: (AgentRole.KNOWLEDGE,),
    Intent.DISCOVERY: (AgentRole.DISCOVERY, AgentRole.KNOWLEDGE),
    Intent.TRAFFIC: (AgentRole.TRAFFIC, AgentRole.PERFORMANCE),
    Intent.SECURITY: (AgentRole.SECURITY, AgentRole.DISCOVERY, AgentRole.TRAFFIC),
    Intent.DNS: (AgentRole.DNS, AgentRole.CONNECTIVITY, AgentRole.ROOT_CAUSE),
    Intent.CONNECTIVITY: (
        AgentRole.CONNECTIVITY,
        AgentRole.DISCOVERY,
        AgentRole.DNS,
        AgentRole.ROOT_CAUSE,
    ),
    Intent.PERFORMANCE: (
        AgentRole.PERFORMANCE,
        AgentRole.CONNECTIVITY,
        AgentRole.DNS,
        AgentRole.TRAFFIC,
        AgentRole.ROOT_CAUSE,
    ),
    Intent.OVERVIEW: (
        AgentRole.DISCOVERY,
        AgentRole.CONNECTIVITY,
        AgentRole.DNS,
        AgentRole.PERFORMANCE,
        AgentRole.TRAFFIC,
        AgentRole.ROOT_CAUSE,
    ),
}


class SupervisorAssessment(Contract):
    route: Route
    needs_investigation: bool
    specialists: tuple[AgentRole, ...]
    escalate_to_user: bool = False
    reason: str = Field(default="", max_length=256)


class SupervisorAgent(BaseAgent):
    """Classifies user requests through Gateway and coordinates bounded investigation loops."""

    def __init__(self, gateway: Gateway) -> None:
        super().__init__(AgentRole.SUPERVISOR)
        self._gateway = gateway

    async def triage(self, objective: str | Intent) -> SupervisorAssessment:
        if isinstance(objective, Intent):
            route = Route(intent=objective, engine="python", elapsed_ms=0.0)
        else:
            route = await self._gateway.classify(objective)
        needs_investigation = route.intent != Intent.UNKNOWN
        specialists = _SPECIALISTS_BY_INTENT[route.intent]
        return SupervisorAssessment(
            route=route,
            needs_investigation=needs_investigation,
            specialists=specialists,
            escalate_to_user=not needs_investigation,
            reason=(
                "Unclear networking symptom; specify connectivity, DNS, traffic, or overview."
                if not needs_investigation
                else ""
            ),
        )

    def should_replan(
        self,
        *,
        intent: Intent,
        results: tuple[ToolResult, ...],
        iteration: int,
        max_iterations: int,
    ) -> tuple[bool, str]:
        """Decide whether new evidence warrants a bounded follow-up diagnostic wave."""
        if iteration >= max_iterations or intent == Intent.UNKNOWN:
            return False, ""
        tools_run = {r.tool for r in results}
        # Replan once if passive route found a gateway IP we are authorized to ping,
        # or if initial DNS lookup failed and authorized alternative resolvers are configured.
        route_ok = next((r for r in results if r.tool == "route" and r.status == "ok"), None)
        if route_ok and route_ok.data:
            gw_ip = route_ok.data.get("gateway_ip")
            if (
                isinstance(gw_ip, str)
                and "ping" not in tools_run
                and self._gateway.policy.settings.authorization.allowed_hosts
                and gw_ip in self._gateway.policy.settings.authorization.allowed_hosts
            ):
                return True, f"Follow-up ping on authorized gateway {gw_ip}"
        dns_res = next((r for r in results if r.tool == "dns" and r.status == "ok"), None)
        if (
            dns_res
            and dns_res.data
            and dns_res.data.get("resolved") is False
            and "dns_compare" not in tools_run
            and self._gateway.policy.settings.authorization.allowed_resolvers
        ):
            return True, "Follow-up multi-resolver comparison after negative DNS lookup"
        return False, ""

    def assess_sufficiency(
        self,
        *,
        results: tuple[ToolResult, ...],
        iteration: int,
        max_iterations: int,
    ) -> tuple[bool, bool]:
        """Return (sufficient_evidence, escalate_to_user)."""
        if any(r.status == "approval_required" for r in results):
            return False, True
        ok_count = sum(1 for r in results if r.status == "ok")
        if ok_count == 0:
            return False, True
        if iteration >= max_iterations:
            return True, False
        return True, False

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]:
        objective = str(message.payload.get("objective") or Intent.OVERVIEW.value)
        assessment = await self.triage(objective)
        reply = self.build_message(
            investigation_id=context.investigation_id,
            correlation_id=context.correlation_id,
            recipient=AgentRole.PLANNER if assessment.needs_investigation else AgentRole.REPORTER,
            message_type=(
                MessageType.TASK_REQUEST
                if assessment.needs_investigation
                else MessageType.ESCALATION
            ),
            task_id=message.task_id,
            payload={
                "intent": assessment.route.intent.value,
                "needs_investigation": assessment.needs_investigation,
                "specialists": ",".join(role.value for role in assessment.specialists),
                "escalate": assessment.escalate_to_user,
            },
            status="ok",
        )
        return (reply,)
