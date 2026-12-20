"""Base agent contract, bounded working memory, and safe inter-agent messaging."""

from collections.abc import Mapping
from typing import Protocol
from uuid import UUID

from pydantic import Field

from netra.config import Contract
from netra.policies.redaction import redact_text
from netra.schemas.agents import AgentMessage, AgentRole, MessageType
from netra.tools.contracts import ToolResult


class AgentContext(Contract):
    """Bounded working context passed across agents without unbounded chat history."""

    investigation_id: UUID
    correlation_id: UUID
    iteration: int = Field(default=1, ge=1, le=12)
    max_iterations: int = Field(default=4, ge=1, le=12)
    token_budget: int = Field(default=4096, ge=0)
    tokens_used: int = Field(default=0, ge=0)
    messages: tuple[AgentMessage, ...] = ()
    evidence: tuple[ToolResult, ...] = ()


def compress_messages(
    messages: tuple[AgentMessage, ...],
    *,
    max_messages: int = 12,
    max_string_chars: int = 256,
) -> tuple[AgentMessage, ...]:
    """Enforce bounded inter-agent context and redact untrusted payloads."""
    bounded = messages[-max(1, max_messages) :]
    compressed: list[AgentMessage] = []
    for msg in bounded:
        clean_payload: dict[str, str | int | float | bool | None] = {}
        for key, value in msg.payload.items():
            if isinstance(value, str):
                sanitized = redact_text(value, redact_network=False)
                clean_payload[key] = sanitized[:max_string_chars]
            else:
                clean_payload[key] = value
        compressed.append(msg.model_copy(update={"payload": clean_payload}))
    return tuple(compressed)


class AgentProtocol(Protocol):
    @property
    def role(self) -> AgentRole: ...

    async def handle(
        self, message: AgentMessage, context: AgentContext
    ) -> tuple[AgentMessage, ...]: ...


class BaseAgent:
    """Shared message construction and untrusted-data sanitization helpers."""

    role: AgentRole

    def __init__(self, role: AgentRole) -> None:
        self.role = role

    def build_message(
        self,
        *,
        investigation_id: UUID,
        correlation_id: UUID,
        recipient: AgentRole,
        message_type: MessageType,
        task_id: UUID | None = None,
        payload: Mapping[str, str | int | float | bool | None] | None = None,
        evidence_ids: tuple[UUID, ...] = (),
        status: str = "ok",
        confidence: float | None = None,
    ) -> AgentMessage:
        safe_payload: dict[str, str | int | float | bool | None] = {}
        for key, val in (payload or {}).items():
            safe_payload[key] = redact_text(val)[:512] if isinstance(val, str) else val
        return AgentMessage(
            investigation_id=investigation_id,
            correlation_id=correlation_id,
            sender=self.role,
            recipient=recipient,
            message_type=message_type,
            task_id=task_id,
            payload=safe_payload,
            evidence_ids=evidence_ids,
            status=status,  # type: ignore[arg-type]
            confidence=confidence,
        )
