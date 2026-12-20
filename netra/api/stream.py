"""Authenticated Server-Sent Events (SSE) and WebSocket adapters over EventBus."""

import asyncio
import json
from collections.abc import AsyncIterator

from netra.core.event_bus import BusEvent, EventBus


def _format_event(event: BusEvent) -> dict[str, object]:
    return {
        "event_id": str(event.event_id),
        "investigation_id": str(event.investigation_id),
        "correlation_id": str(event.correlation_id),
        "event_type": event.event_type,
        "state": event.state.value if event.state is not None else None,
        "agent": event.agent.value if event.agent else None,
        "timestamp": event.timestamp.isoformat(),
        "evidence_ids": [str(eid) for eid in event.evidence_ids],
        "summary": event.summary,
    }


async def sse_event_stream(
    bus: EventBus, *, once: bool = False, max_events: int | None = None
) -> AsyncIterator[str]:
    """Yield formatted SSE lines for live EventBus events with clean queue unsubscribe."""
    queue: asyncio.Queue[BusEvent] = asyncio.Queue(maxsize=128)

    def _on_event(ev: BusEvent) -> None:
        if queue.full():
            with_discard = queue.get_nowait()
            del with_discard
        queue.put_nowait(ev)

    bus.subscribe(_on_event)
    sent = 0
    try:
        # Send recent buffered events first so newly connected panels see immediate context.
        for recent in bus.history[-10:]:
            payload = json.dumps(_format_event(recent))
            yield f"event: {recent.event_type}\ndata: {payload}\n\n"
            sent += 1
            if max_events is not None and sent >= max_events:
                return

        yield 'event: stream.connected\ndata: {"status":"listening"}\n\n'
        if once or (max_events is not None and sent >= max_events):
            return

        while max_events is None or sent < max_events:
            try:
                ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                payload = json.dumps(_format_event(ev))
                yield f"event: {ev.event_type}\ndata: {payload}\n\n"
                sent += 1
            except TimeoutError:
                yield ": keepalive\n\n"
    finally:
        bus.unsubscribe(_on_event)


def recent_bus_events(bus: EventBus, limit: int = 30) -> list[dict[str, object]]:
    return [_format_event(ev) for ev in bus.history[-max(1, limit) :]]
