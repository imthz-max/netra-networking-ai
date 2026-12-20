"""Centralized policy engine coordinating spend caps, targets, approvals, and redaction."""

from datetime import datetime, timedelta
from uuid import UUID

from netra.audit import AuditComponent, Event, Reason, audit
from netra.config import Settings
from netra.policies.approval import ApprovalManager
from netra.policies.permissions import PolicyDecision, authorize_tool
from netra.policies.redaction import contains_sensitive_data, redact_text
from netra.policy import Terms
from netra.schemas.common import RiskLevel


class PolicyEngine:
    """Enforces $0.00 spend rules, explicit target authorization, and emergency stop."""

    def __init__(self, settings: Settings, approvals: ApprovalManager | None = None) -> None:
        self.settings = settings
        self.approvals = approvals or ApprovalManager()
        self._emergency_stopped = False

    @property
    def emergency_stopped(self) -> bool:
        return self._emergency_stopped

    def trip_emergency_stop(self) -> None:
        self._emergency_stopped = True
        audit(Event.EMERGENCY_STOP, reason=Reason.EMERGENCY_STOP, component=AuditComponent.POLICY)

    def clear_emergency_stop(self) -> None:
        self._emergency_stopped = False

    def check_model_terms(
        self,
        terms: Terms,
        *,
        provider: str,
        now: datetime,
        window: timedelta = timedelta(),
    ) -> Reason | None:
        if self._emergency_stopped:
            return Reason.EMERGENCY_STOP
        if provider not in self.settings.providers.enabled_providers:
            return Reason.POLICY
        if terms.delivery == "hosted" and not self.settings.providers.allow_hosted_free_tiers:
            return Reason.HOSTED_OPT_IN_REQUIRED
        denied = terms.denial(
            now, window, allow_hosted=self.settings.providers.allow_hosted_free_tiers
        )

        # No hosted account/model pair has an independently verified hard stop.
        # Opt-in and an adapter-provided price schedule cannot establish trust.
        if denied is not None:
            return denied
        if terms.delivery != "local" or provider not in {"python", "llama_cpp", "ollama"}:
            return Reason.UNTRUSTED
        return None

    def check_tool(
        self,
        risk_level: RiskLevel,
        *,
        action: str = "",
        target: str | None = None,
        capability: str | None = None,
        approval_id: UUID | None = None,
        now: datetime | None = None,
    ) -> PolicyDecision:
        decision = authorize_tool(
            risk_level,
            target=target,
            auth=self.settings.authorization,
            targets=self.settings.targets,
            emergency_stopped=self._emergency_stopped,
            capability=capability,
        )
        if not decision.allowed:
            audit(Event.DENIED, reason=decision.reason, component=AuditComponent.POLICY)
            return decision
        if decision.requires_approval:
            if (
                approval_id is not None
                and target is not None
                and self.approvals.consume(approval_id, action=action, target_scope=target, now=now)
            ):
                return PolicyDecision(allowed=True, requires_approval=False, risk_level=risk_level)
            audit(Event.DENIED, reason=Reason.APPROVAL_REQUIRED, component=AuditComponent.POLICY)
            return PolicyDecision(
                allowed=False,
                requires_approval=True,
                reason=Reason.APPROVAL_REQUIRED,
                risk_level=risk_level,
            )
        return decision

    def screen_prompt(self, text: str) -> bool:
        """Return True if prompt is safe (no detected credential patterns)."""
        return not contains_sensitive_data(text)

    def redact_for_external(self, text: str) -> str:
        """Redact secrets and optionally private network addresses before hosted dispatch."""
        return redact_text(
            text, redact_network=not self.settings.providers.send_sanitized_context_to_hosted
        )
