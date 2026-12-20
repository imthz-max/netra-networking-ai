from datetime import UTC, datetime
from enum import StrEnum, auto
from typing import Literal, Self
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, model_validator

from netra.config import Contract


class Tool(StrEnum):
    INTERFACES = auto()
    ROUTE = auto()
    DNS = auto()
    TCP = auto()


class Metrics(Contract):
    interfaces_up: int | None = Field(default=None, ge=0)
    interfaces_total: int | None = Field(default=None, ge=0)
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_received: int | None = Field(default=None, ge=0)
    default_route: bool | None = None
    resolved: bool | None = None
    dns_ms: float | None = Field(default=None, ge=0)
    connected: bool | None = None
    latency_ms: float | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def valid_counts(self) -> Self:
        if self.interfaces_up is not None and (
            self.interfaces_total is None or self.interfaces_total < self.interfaces_up
        ):
            raise ValueError("Invalid interface counts")
        return self


class Spec(Contract):
    description: str
    fields: frozenset[str]
    permission: Literal["passive", "dns_name", "service_ip"]
    timeout_seconds: int = 3
    max_bytes: int = 1024


REGISTRY = {
    Tool.INTERFACES: Spec(
        description="Read local non-loopback interface counts and byte counters",
        fields=frozenset({"interfaces_up", "interfaces_total", "bytes_sent", "bytes_received"}),
        permission="passive",
    ),
    Tool.ROUTE: Spec(
        description="Check for a default IPv4 route on macOS or Linux",
        fields=frozenset({"default_route"}),
        permission="passive",
    ),
    Tool.DNS: Spec(
        description="Resolve the authorized name with the system resolver",
        fields=frozenset({"resolved", "dns_ms"}),
        permission="dns_name",
    ),
    Tool.TCP: Spec(
        description="Check the configured private service without an application payload",
        fields=frozenset({"connected", "latency_ms"}),
        permission="service_ip",
    ),
}


class Evidence(Contract):
    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    tool: Tool
    status: Literal["ok", "denied", "timeout", "unavailable", "invalid", "rate_limited"]
    metrics: Metrics | None = None
    simulated: bool = False

    @model_validator(mode="after")
    def check_measurement(self) -> Self:
        if self.status == "ok":
            if self.metrics is None or set(self.metrics.model_dump(exclude_none=True)) != (
                REGISTRY[self.tool].fields
            ):
                raise ValueError("Missing or unexpected measurements")
        elif self.metrics is not None:
            raise ValueError("An unsuccessful tool cannot supply facts")
        return self


class ToolResult(Contract):
    """Typed output contract for the Phase 2 expanded tool execution engine."""

    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    tool: str = Field(min_length=1, max_length=64)
    status: Literal[
        "ok",
        "denied",
        "approval_required",
        "timeout",
        "unavailable",
        "invalid",
        "rate_limited",
    ]
    data: dict[str, object] | None = None
    error: str | None = Field(default=None, max_length=256)
    audit_metadata: dict[str, str] = Field(default_factory=dict)
    simulated: bool = False

    @model_validator(mode="after")
    def check_result_consistency(self) -> Self:
        if self.status == "ok":
            if self.data is None or self.error is not None:
                raise ValueError("Successful ToolResult requires data and no error")
        elif self.data is not None:
            raise ValueError("Unsuccessful ToolResult cannot supply data")
        return self
