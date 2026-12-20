"""Governance, human approval, model usage, evaluation, and audit record schemas."""

from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum, auto
from typing import Literal
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, field_validator

from netra.audit import Event, Reason
from netra.config import Contract
from netra.schemas.common import RiskLevel


class ApprovalStatus(StrEnum):
    PENDING = auto()
    APPROVED = auto()
    REJECTED = auto()
    EXPIRED = auto()


class ApprovalRequest(Contract):
    id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID | None = None
    action: str = Field(min_length=1, max_length=128)
    risk_level: RiskLevel
    target_scope: str = Field(min_length=1, max_length=253, repr=False)
    status: ApprovalStatus = ApprovalStatus.PENDING
    requested_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: AwareDatetime
    decided_at: AwareDatetime | None = None


class ProviderUsageRecord(Contract):
    id: UUID = Field(default_factory=uuid4)
    provider: str = Field(min_length=1, max_length=64)
    model_id: str = Field(min_length=1, max_length=128)
    day_utc: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    requests_count: int = Field(ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: Decimal = Decimal("0.00")

    @field_validator("estimated_cost_usd", mode="before")
    @classmethod
    def exact_zero_cost(cls, value: object) -> Decimal:
        if type(value) is not Decimal or not value.is_finite() or value != Decimal("0.00"):
            raise ValueError("API spend must remain exact Decimal('0.00')")
        return value


class ModelEvaluationRecord(Contract):
    id: UUID = Field(default_factory=uuid4)
    provider: str = Field(min_length=1, max_length=64)
    model_id: str = Field(min_length=1, max_length=128)
    dataset: str = Field(min_length=1, max_length=64)
    split: Literal["development", "held_out"]
    accuracy: float = Field(ge=0.0, le=1.0)
    json_compliance: float = Field(ge=0.0, le=1.0)
    mean_latency_ms: float = Field(ge=0.0)
    evaluated_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))


class AuditEventRecord(Contract):
    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    event: Event
    reason: Reason | None = None
    component: str = Field(default="core", pattern=r"^[a-z0-9_]+$")
    investigation_id: UUID | None = None
