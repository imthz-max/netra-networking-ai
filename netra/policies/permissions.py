"""Target, subnet, resolver, and tool-risk authorization rules."""

from ipaddress import IPv4Address, IPv4Network

from netra.audit import Reason
from netra.config import AuthorizationScope, Contract, Targets
from netra.schemas.common import RiskLevel


class PolicyDecision(Contract):
    allowed: bool
    requires_approval: bool = False
    reason: Reason | None = None
    risk_level: RiskLevel


def is_authorized_subnet(cidr: str, auth: AuthorizationScope) -> bool:
    try:
        candidate = IPv4Network(cidr, strict=False)
    except ValueError:
        return False
    return any(candidate.subnet_of(IPv4Network(allowed)) for allowed in auth.allowed_subnets)


def is_authorized_resolver(resolver_ip: str, auth: AuthorizationScope) -> bool:
    try:
        normalized = str(IPv4Address(resolver_ip))
    except ValueError:
        return False
    return normalized in auth.allowed_resolvers


def is_authorized_target(target: str, auth: AuthorizationScope, targets: Targets) -> bool:
    lowered = target.strip().lower()
    if not lowered:
        return False
    if targets.dns_name and lowered == targets.dns_name:
        return True
    if targets.service_ip and lowered == targets.service_ip:
        return True
    if lowered in auth.allowed_hosts:
        return True
    try:
        address = IPv4Address(lowered)
    except ValueError:
        return False
    return any(address in IPv4Network(subnet) for subnet in auth.allowed_subnets)


def authorize_tool(
    risk_level: RiskLevel,
    *,
    target: str | None,
    auth: AuthorizationScope,
    targets: Targets,
    emergency_stopped: bool,
    capability: str | None = None,
) -> PolicyDecision:
    if emergency_stopped:
        return PolicyDecision(
            allowed=False,
            reason=Reason.EMERGENCY_STOP,
            risk_level=risk_level,
        )
    if risk_level == RiskLevel.MUTATING_FORBIDDEN:
        return PolicyDecision(allowed=False, reason=Reason.POLICY, risk_level=risk_level)
    if risk_level == RiskLevel.PASSIVE:
        return PolicyDecision(allowed=True, risk_level=risk_level)
    if risk_level == RiskLevel.RESTRICTED:
        if capability == "active_discovery" and not auth.allow_active_discovery:
            return PolicyDecision(allowed=False, reason=Reason.POLICY, risk_level=risk_level)
        if capability == "packet_capture" and not auth.allow_packet_capture:
            return PolicyDecision(allowed=False, reason=Reason.POLICY, risk_level=risk_level)
    if target is None:
        return PolicyDecision(
            allowed=False, reason=Reason.UNAUTHORIZED_TARGET, risk_level=risk_level
        )
    if not (
        is_authorized_target(target, auth, targets)
        or is_authorized_subnet(target, auth)
        or is_authorized_resolver(target, auth)
    ):
        return PolicyDecision(
            allowed=False, reason=Reason.UNAUTHORIZED_TARGET, risk_level=risk_level
        )
    needs_approval = risk_level == RiskLevel.RESTRICTED and auth.require_approval_for_restricted
    return PolicyDecision(
        allowed=True,
        requires_approval=needs_approval,
        reason=Reason.APPROVAL_REQUIRED if needs_approval else None,
        risk_level=risk_level,
    )
