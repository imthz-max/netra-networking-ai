"""Layer 0 observation, device inventory, topology, and baseline schemas."""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.config import Contract
from netra.schemas.common import Severity


class InterfaceRecord(Contract):
    name: str = Field(min_length=1, max_length=64, repr=False)
    is_up: bool
    speed_mbps: int | None = Field(default=None, ge=0)
    mtu: int | None = Field(default=None, ge=68)
    bytes_sent: int = Field(ge=0)
    bytes_received: int = Field(ge=0)
    errors_in: int = Field(default=0, ge=0)
    errors_out: int = Field(default=0, ge=0)
    drops_in: int = Field(default=0, ge=0)
    drops_out: int = Field(default=0, ge=0)


class DeviceRecord(Contract):
    id: UUID = Field(default_factory=uuid4)
    ip_address: str = Field(min_length=3, max_length=64, repr=False)
    mac_address: str | None = Field(default=None, max_length=32, repr=False)
    hostname: str | None = Field(default=None, max_length=253, repr=False)
    role: Literal["gateway", "host", "resolver", "service", "unknown"] = "unknown"
    authorized: bool = False
    reachable: bool = True
    first_seen: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))


class TopologyLink(Contract):
    source_id: UUID
    target_id: UUID
    link_type: Literal["l2_neighbor", "default_route", "dns_resolver", "tcp_service", "hop"]
    link_source: Literal["observed", "inferred"]
    latency_ms: float | None = Field(default=None, ge=0)
    evidence_id: UUID


class TopologyGraph(Contract):
    """Typed network topology representation distinguishing observed vs inferred links."""

    devices: tuple[DeviceRecord, ...] = ()
    links: tuple[TopologyLink, ...] = ()
    subnets: tuple[str, ...] = ()
    appeared_ips: tuple[str, ...] = ()
    disappeared_ips: tuple[str, ...] = ()


class BaselineSnapshot(Contract):
    metric: str = Field(min_length=1, max_length=64)
    scope: str = Field(default="host", min_length=1, max_length=64)
    sample_count: int = Field(ge=0)
    median_value: float | None = None
    mad_value: float | None = Field(default=None, ge=0)
    updated_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    simulated: bool = False


class AnomalyEvent(Contract):
    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    metric: str = Field(min_length=1, max_length=64)
    observed_value: float
    baseline_value: float | None = None
    severity: Severity
    summary: str = Field(min_length=1, max_length=256)
    evidence_id: UUID | None = None
    simulated: bool = False


class NetworkObservation(Contract):
    id: UUID = Field(default_factory=uuid4)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    category: Literal["interfaces", "route", "dns", "connectivity", "latency", "traffic", "devices"]
    status: Literal["ok", "denied", "timeout", "unavailable", "invalid", "rate_limited"]
    values: dict[str, int | float | bool | str | None] = Field(default_factory=dict)
    simulated: bool = False
