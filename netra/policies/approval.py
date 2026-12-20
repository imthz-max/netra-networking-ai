"""Explicit human approval gate for restricted operations."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from netra.audit import AuditComponent, Event, Reason, audit
from netra.schemas.common import RiskLevel
from netra.schemas.governance import ApprovalRequest, ApprovalStatus


class ApprovalManager:
    """Tracks bounded, explicit human approvals; LLM text can never grant approval."""

    def __init__(self) -> None:
        self._requests: dict[UUID, ApprovalRequest] = {}
        self._consumed: set[UUID] = set()

    def request(
        self,
        *,
        action: str,
        risk_level: RiskLevel,
        target_scope: str,
        investigation_id: UUID | None = None,
        ttl: timedelta = timedelta(minutes=10),
        now: datetime | None = None,
    ) -> ApprovalRequest:
        if risk_level == RiskLevel.MUTATING_FORBIDDEN:
            raise ValueError("Mutating actions cannot be approved in v1")
        if ttl <= timedelta():
            raise ValueError("Approval TTL must be positive")
        current = (now or datetime.now(UTC)).astimezone(UTC)
        item = ApprovalRequest(
            investigation_id=investigation_id,
            action=action,
            risk_level=risk_level,
            target_scope=target_scope,
            requested_at=current,
            expires_at=current + ttl,
        )
        self._requests[item.id] = item
        audit(
            Event.APPROVAL_REQUIRED,
            reason=Reason.APPROVAL_REQUIRED,
            component=AuditComponent.POLICY,
        )
        return item

    def decide(
        self, approval_id: UUID, *, approved: bool, now: datetime | None = None
    ) -> ApprovalRequest:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        item = self._requests[approval_id]
        if item.status != ApprovalStatus.PENDING:
            raise ValueError("Approval request has already been decided")
        if current >= item.expires_at:
            expired = item.model_copy(
                update={"status": ApprovalStatus.EXPIRED, "decided_at": current}
            )
            self._requests[approval_id] = expired
            audit(Event.APPROVAL_DENIED, reason=Reason.EXPIRED, component=AuditComponent.POLICY)
            return expired
        updated = item.model_copy(
            update={
                "status": ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED,
                "decided_at": current,
            }
        )
        self._requests[approval_id] = updated
        audit(
            Event.APPROVAL_GRANTED if approved else Event.APPROVAL_DENIED,
            reason=None if approved else Reason.POLICY,
            component=AuditComponent.POLICY,
        )
        return updated

    def consume(
        self,
        approval_id: UUID,
        *,
        action: str,
        target_scope: str,
        now: datetime | None = None,
    ) -> bool:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        item = self._requests.get(approval_id)
        if item is None or approval_id in self._consumed:
            return False
        if item.status != ApprovalStatus.APPROVED or current >= item.expires_at:
            return False
        if item.action != action or item.target_scope != target_scope:
            return False
        self._consumed.add(approval_id)
        return True

    def list_requests(self) -> tuple[ApprovalRequest, ...]:
        return tuple(self._requests.values())
