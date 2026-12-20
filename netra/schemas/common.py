"""Shared enums and foundational types across NETRA layers."""

from enum import StrEnum, auto


class RiskLevel(StrEnum):
    PASSIVE = auto()
    ACTIVE_READ_ONLY = auto()
    RESTRICTED = auto()
    MUTATING_FORBIDDEN = auto()


class LifecycleState(StrEnum):
    IDLE = auto()
    OBSERVING = auto()
    ANOMALY_DETECTED = auto()
    PLANNING = auto()
    EXECUTING = auto()
    ANALYZING = auto()
    VERIFYING = auto()
    REPLANNING = auto()
    WAITING_FOR_APPROVAL = auto()
    REPORTING = auto()
    COMPLETED = auto()
    FAILED = auto()
    CANCELLED = auto()


class Severity(StrEnum):
    INFO = auto()
    WARNING = auto()
    CRITICAL = auto()


class VerificationStatus(StrEnum):
    OBSERVATIONS_VERIFIED = auto()
    INSUFFICIENT_EVIDENCE = auto()
    CONFLICTING_EVIDENCE = auto()
    REJECTED = auto()
