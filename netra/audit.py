"""Structured audit events. Only fixed codes can enter the log."""

import json
import logging
from datetime import UTC, datetime
from enum import StrEnum, auto

_logger = logging.getLogger(__name__)


class Event(StrEnum):
    STARTUP = auto()
    DENIED = auto()
    SUCCESS = auto()
    FALLBACK = auto()
    DISABLED = auto()
    EMERGENCY_STOP = auto()
    APPROVAL_REQUIRED = auto()
    APPROVAL_GRANTED = auto()
    APPROVAL_DENIED = auto()
    PROVIDER_SWITCH = auto()


class Reason(StrEnum):
    PAID = auto()
    UNTRUSTED = auto()
    EXPIRED = auto()
    QUOTA = auto()
    UNAVAILABLE = auto()
    TIMEOUT = auto()
    INVALID_OUTPUT = auto()
    CARD_REQUIRED = auto()
    PAID_FALLBACK = auto()
    BUDGET = auto()
    CIRCUIT_OPEN = auto()
    POLICY = auto()
    HOSTED_OPT_IN_REQUIRED = auto()
    APPROVAL_REQUIRED = auto()
    EMERGENCY_STOP = auto()
    UNAUTHORIZED_TARGET = auto()


class AuditComponent(StrEnum):
    CORE = auto()
    POLICY = auto()
    GATEWAY = auto()
    TOOLS = auto()
    ORCHESTRATOR = auto()
    MEMORY = auto()
    MONITOR = auto()
    API = auto()
    TELEGRAM = auto()


def configure_audit() -> None:
    """Enable JSON lines on stderr at application startup."""
    if not _logger.handlers:
        _logger.addHandler(logging.StreamHandler())
    _logger.propagate = False
    _logger.setLevel(logging.INFO)


def audit(
    event: Event, *, reason: Reason | None = None, component: AuditComponent | None = None
) -> None:
    """Reject free text at runtime, including exception details and prompts."""
    if not isinstance(event, Event) or (reason is not None and not isinstance(reason, Reason)):
        raise TypeError("Audit fields must be Event and optional Reason codes")
    if component is not None and not isinstance(component, AuditComponent):
        raise TypeError("Audit component must be an AuditComponent code")
    record = {"timestamp": datetime.now(UTC).isoformat(), "event": event.value}
    if reason is not None:
        record["reason"] = reason.value
    if component is not None:
        record["component"] = component.value
    _logger.info(json.dumps(record))
