"""There is deliberately no cost override or paid fallback setting."""

import os
import re
import tomllib
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

type ProviderName = Literal[
    "python", "llama_cpp", "ollama", "groq", "gemini", "openrouter", "kilo", "freeai"
]
type RuntimeProfile = Literal["balanced", "macbook_air_m2"]

_PRIVATE_NETWORKS = tuple(
    IPv4Network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
    )
)
_LOOPBACK_HTTP = re.compile(
    r"^http://(?:127\.0\.0\.1|localhost)(?::([1-9][0-9]{0,4}))?(?:/[A-Za-z0-9_./-]*)?$"
)


def _to_tuple(value: object) -> object:
    if isinstance(value, list):
        return tuple(value)
    return value


def _validate_ascii_hostname(value: str) -> str:
    labels = value.split(".")
    if (
        len(labels) < 2
        or not labels[-1].isalpha()
        or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError("Specify one exact ASCII DNS name without a trailing dot")
    return value.lower()


def _is_private_ipv4(address: IPv4Address) -> bool:
    blocks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    return any(address in IPv4Network(block) for block in blocks)


class Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True, allow_inf_nan=False
    )


class Targets(Contract):
    """Explicit health-check permissions. Prompts never supply destinations."""

    service_ip: str | None = Field(default=None, repr=False)
    service_port: int | None = Field(default=None, ge=1, le=65535)
    dns_name: str | None = Field(default=None, min_length=3, max_length=253, repr=False)

    @field_validator("dns_name")
    @classmethod
    def exact_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_ascii_hostname(value)

    @model_validator(mode="after")
    def single_private_service(self) -> Self:
        if (self.service_ip is None) != (self.service_port is None):
            raise ValueError("Configure the service IP and port together")
        if self.service_ip is not None and not _is_private_ipv4(IPv4Address(self.service_ip)):
            raise ValueError("Expected one private or loopback IPv4 service")
        return self


class Limits(Contract):
    """Configurable operational bounds optimized for local execution on macOS."""

    llm_requests_per_investigation: int = Field(default=4, ge=0, le=20)
    tokens_per_investigation: int = Field(default=4096, ge=0, le=65536)
    max_concurrent_investigations: int = Field(default=1, ge=1, le=4)
    tool_timeout_seconds: int = Field(default=10, ge=1, le=60)
    max_agent_iterations: int = Field(default=4, ge=1, le=12)
    monitoring_interval_seconds: int = Field(default=60, ge=10, le=86400)
    max_stored_evidence_mb: int = Field(default=256, ge=16, le=4096)
    daily_provider_calls: int = Field(default=50, ge=0, le=5000)

    @classmethod
    def macbook_air_m2(cls) -> Self:
        """Conservative CPU, token, concurrency, and disk preset for 8GB Apple Silicon."""
        return cls(
            llm_requests_per_investigation=4,
            tokens_per_investigation=2048,
            max_concurrent_investigations=1,
            tool_timeout_seconds=8,
            max_agent_iterations=3,
            monitoring_interval_seconds=60,
            max_stored_evidence_mb=128,
            daily_provider_calls=40,
        )


class AuthorizationScope(Contract):
    """Explicit authorization allowlists; network access never implies scan permission."""

    allowed_subnets: tuple[str, ...] = Field(default=(), repr=False)
    allowed_hosts: tuple[str, ...] = Field(default=(), repr=False)
    allowed_resolvers: tuple[str, ...] = Field(default=(), repr=False)
    allow_active_discovery: bool = False
    allow_packet_capture: bool = False
    require_approval_for_restricted: bool = True

    @field_validator("allowed_subnets", "allowed_hosts", "allowed_resolvers", mode="before")
    @classmethod
    def normalize_sequence(cls, value: object) -> object:
        return _to_tuple(value)

    @field_validator("allowed_subnets")
    @classmethod
    def private_subnets_only(cls, subnets: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for raw in subnets:
            network = IPv4Network(raw, strict=False)
            if not any(network.subnet_of(block) for block in _PRIVATE_NETWORKS):
                raise ValueError("Authorized subnets must lie within private or loopback ranges")
            if network.prefixlen < 8:
                raise ValueError("Authorized subnet prefix is too broad")
            normalized.append(str(network))
        return tuple(normalized)

    @field_validator("allowed_hosts")
    @classmethod
    def valid_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for raw in hosts:
            try:
                address = IPv4Address(raw)
            except ValueError:
                if len(raw) < 3 or len(raw) > 253:
                    raise ValueError("Invalid authorized hostname") from None
                normalized.append(_validate_ascii_hostname(raw))
            else:
                if not _is_private_ipv4(address):
                    raise ValueError("Authorized IPv4 hosts must be private or loopback")
                normalized.append(str(address))
        return tuple(normalized)

    @field_validator("allowed_resolvers")
    @classmethod
    def valid_resolvers(cls, resolvers: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(str(IPv4Address(raw)) for raw in resolvers)


class ProviderPreferences(Contract):
    """Explicit opt-in settings for local and verified free-tier providers."""

    allow_hosted_free_tiers: bool = False
    enabled_providers: tuple[ProviderName, ...] = ("python", "llama_cpp")
    local_endpoint_url: str | None = Field(default=None, repr=False)
    send_sanitized_context_to_hosted: bool = False

    @field_validator("enabled_providers", mode="before")
    @classmethod
    def normalize_providers(cls, value: object) -> object:
        return _to_tuple(value)

    @field_validator("local_endpoint_url")
    @classmethod
    def loopback_endpoint_only(cls, value: str | None) -> str | None:
        if value is None:
            return None
        match = _LOOPBACK_HTTP.fullmatch(value)
        if match is None:
            raise ValueError("Local HTTP inference endpoints must bind to localhost or 127.0.0.1")
        if match.group(1) is not None and not 1 <= int(match.group(1)) <= 65535:
            raise ValueError("Invalid local endpoint port")
        return value


class AlertPreferences(Contract):
    min_severity: Literal["info", "warning", "critical"] = "warning"
    suppress_duplicates: bool = True
    telegram_enabled: bool = False


class Settings(Contract):
    targets: Targets = Field(default_factory=Targets, repr=False)
    limits: Limits = Field(default_factory=Limits)
    runtime_profile: RuntimeProfile = "balanced"
    authorization: AuthorizationScope = Field(default_factory=AuthorizationScope, repr=False)
    providers: ProviderPreferences = Field(default_factory=ProviderPreferences)
    alerts: AlertPreferences = Field(default_factory=AlertPreferences)
    local_model: str | None = Field(default=None, min_length=1, max_length=4096, repr=False)
    local_disable_at: AwareDatetime | None = None
    monitor_seconds: int = Field(default=60, ge=10, le=86400)
    daily_calls: int = Field(default=20, ge=0, le=1000)
    calls_per_investigation: int = Field(default=1, ge=0, le=5)
    tokens_per_investigation: int = Field(default=1024, ge=0, le=8192)
    timeout_seconds: int = Field(default=20, ge=1, le=120)

    @field_validator("local_model")
    @classmethod
    def filesystem_only(cls, value: str | None) -> str | None:
        if value is not None and (
            not value.startswith("/")
            or value.startswith("//")
            or not value.endswith(".gguf")
            or "\x00" in value
        ):
            raise ValueError("Expected an absolute local GGUF path")
        return value

    @classmethod
    def load(cls, path: Path | None = None) -> Self:
        values = tomllib.loads(path.read_text(encoding="utf-8")) if path else {}
        # Only NETRA_LOCAL_MODEL alters loaded Settings; provider API keys remain in env
        # and require explicit opt-in via providers.allow_hosted_free_tiers.
        if "NETRA_LOCAL_MODEL" in os.environ:
            values["local_model"] = os.environ["NETRA_LOCAL_MODEL"]
        return cls.model_validate(values)

    @classmethod
    def for_macbook_air_m2(cls, *, local_model: str | None = None) -> Self:
        """Return validated settings tuned for zero-cost local inference on MacBook Air M2."""
        return cls(
            runtime_profile="macbook_air_m2",
            limits=Limits.macbook_air_m2(),
            providers=ProviderPreferences(
                allow_hosted_free_tiers=False,
                enabled_providers=("python", "llama_cpp"),
            ),
            local_model=local_model,
            daily_calls=20,
            calls_per_investigation=1,
            tokens_per_investigation=1024,
            timeout_seconds=20,
            monitor_seconds=60,
        )
