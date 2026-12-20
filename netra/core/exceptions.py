"""Normalized domain exceptions. Error messages never carry secrets or raw user input."""

from netra.audit import Reason


class NetraError(Exception):
    """Base error with a fixed machine-readable reason code."""

    def __init__(self, message: str, *, reason: Reason | None = None) -> None:
        super().__init__(message)
        self.reason = reason


class PolicyDeniedError(NetraError):
    """Raised when the centralized policy engine blocks an operation."""


class AuthorizationError(PolicyDeniedError):
    """Raised when a target, subnet, resolver, or command lacks authorization."""


class EmergencyStopError(PolicyDeniedError):
    """Raised when the operator emergency stop has halted execution."""


class BudgetExceededError(NetraError):
    """Raised when investigation token, call, or iteration budgets are exhausted."""


class QuotaExceededError(NetraError):
    """Raised when daily or provider-level free-tier quotas are exhausted."""


class ProviderUnavailableError(NetraError):
    """Raised when an inference provider or local model cannot serve a request."""


class ToolExecutionError(NetraError):
    """Raised when a diagnostic tool fails validation, timing, or execution."""


class VerificationError(NetraError):
    """Raised when independent verification detects fabricated or invalid claims."""


class StorageError(NetraError):
    """Raised when persistence or schema migration fails."""


class StateTransitionError(NetraError):
    """Raised on an invalid lifecycle state transition."""
