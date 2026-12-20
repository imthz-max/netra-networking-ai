"""Typed internal async event bus for traceable orchestration updates."""

import inspect
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field

from netra.config import Contract
from netra.schemas.agents import AgentRole
from netra.schemas.common import LifecycleState


class BusEvent(Contract):
    event_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    correlation_id: UUID
    event_type: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    state: LifecycleState | None = None
    agent: AgentRole | None = None
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    evidence_ids: tuple[UUID, ...] = ()
    summary: str = Field(default="", max_length=256)


type EventSubscriber = Callable[[BusEvent], Awaitable[None] | None]


class EventBus:
    """In-process pub/sub bus retaining a bounded chronological audit trail."""

    def __init__(self, *, max_history: int = 512) -> None:
        self._subscribers: list[EventSubscriber] = []
        self._events: list[BusEvent] = []
        self._max_history = max(16, max_history)

    def subscribe(self, handler: EventSubscriber) -> None:
        if handler not in self._subscribers:
            self._subscribers.append(handler)

    def unsubscribe(self, handler: EventSubscriber) -> None:
        if handler in self._subscribers:
            self._subscribers.remove(handler)

    async def publish(self, event: BusEvent) -> None:
        self._events.append(event)
        if len(self._events) > self._max_history:
            self._events.pop(0)
        for handler in tuple(self._subscribers):
            result = handler(event)
            if inspect.isawaitable(result):
                await result

    def events_for(self, investigation_id: UUID) -> tuple[BusEvent, ...]:
        return tuple(e for e in self._events if e.investigation_id == investigation_id)

    @property
    def history(self) -> tuple[BusEvent, ...]:
        return tuple(self._events)
