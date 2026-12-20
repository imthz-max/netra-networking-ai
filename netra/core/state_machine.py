"""Investigation lifecycle state machine with loop bounds and immutable trace records."""

from datetime import UTC, datetime
from types import MappingProxyType
from uuid import UUID

from pydantic import AwareDatetime, Field

from netra.audit import Reason
from netra.config import Contract
from netra.core.exceptions import BudgetExceededError, StateTransitionError
from netra.schemas.common import LifecycleState

ALLOWED_TRANSITIONS: MappingProxyType[LifecycleState, frozenset[LifecycleState]] = MappingProxyType(
    {
        LifecycleState.IDLE: frozenset(
            {
                LifecycleState.OBSERVING,
                LifecycleState.PLANNING,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.OBSERVING: frozenset(
            {
                LifecycleState.ANOMALY_DETECTED,
                LifecycleState.PLANNING,
                LifecycleState.COMPLETED,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.ANOMALY_DETECTED: frozenset(
            {
                LifecycleState.PLANNING,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.PLANNING: frozenset(
            {
                LifecycleState.EXECUTING,
                LifecycleState.WAITING_FOR_APPROVAL,
                LifecycleState.REPORTING,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.EXECUTING: frozenset(
            {
                LifecycleState.ANALYZING,
                LifecycleState.WAITING_FOR_APPROVAL,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.ANALYZING: frozenset(
            {
                LifecycleState.VERIFYING,
                LifecycleState.REPLANNING,
                LifecycleState.REPORTING,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.VERIFYING: frozenset(
            {
                LifecycleState.REPORTING,
                LifecycleState.REPLANNING,
                LifecycleState.WAITING_FOR_APPROVAL,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.REPLANNING: frozenset(
            {
                LifecycleState.PLANNING,
                LifecycleState.EXECUTING,
                LifecycleState.WAITING_FOR_APPROVAL,
                LifecycleState.REPORTING,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.WAITING_FOR_APPROVAL: frozenset(
            {
                LifecycleState.PLANNING,
                LifecycleState.EXECUTING,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.REPORTING: frozenset(
            {
                LifecycleState.COMPLETED,
                LifecycleState.CANCELLED,
                LifecycleState.FAILED,
            }
        ),
        LifecycleState.COMPLETED: frozenset(),
        LifecycleState.FAILED: frozenset(),
        LifecycleState.CANCELLED: frozenset(),
    }
)

TERMINAL_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.COMPLETED, LifecycleState.FAILED, LifecycleState.CANCELLED}
)


class StateTransitionRecord(Contract):
    investigation_id: UUID
    from_state: LifecycleState
    to_state: LifecycleState
    iteration: int = Field(ge=1)
    timestamp: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    reason: str = Field(default="", max_length=128)
    evidence_ids: tuple[UUID, ...] = ()


class InvestigationStateMachine:
    """Enforces valid lifecycle transitions and bounded replanning iterations."""

    def __init__(
        self,
        investigation_id: UUID,
        *,
        initial_state: LifecycleState = LifecycleState.IDLE,
        max_iterations: int = 4,
    ) -> None:
        if max_iterations < 1:
            raise ValueError("max_iterations must be at least 1")
        self.investigation_id = investigation_id
        self._state = initial_state
        self._iteration = 1
        self._max_iterations = max_iterations
        self._history: list[StateTransitionRecord] = []

    @property
    def state(self) -> LifecycleState:
        return self._state

    @property
    def iteration(self) -> int:
        return self._iteration

    @property
    def is_terminal(self) -> bool:
        return self._state in TERMINAL_STATES

    @property
    def history(self) -> tuple[StateTransitionRecord, ...]:
        return tuple(self._history)

    def transition(
        self,
        target: LifecycleState,
        *,
        reason: str = "",
        evidence_ids: tuple[UUID, ...] = (),
    ) -> StateTransitionRecord:
        allowed = ALLOWED_TRANSITIONS[self._state]
        if target not in allowed:
            raise StateTransitionError(
                f"Invalid transition {self._state.value} -> {target.value}",
                reason=Reason.POLICY,
            )
        if target == LifecycleState.REPLANNING:
            if self._iteration >= self._max_iterations:
                raise BudgetExceededError(
                    "Maximum agent replanning iterations reached",
                    reason=Reason.BUDGET,
                )
            self._iteration += 1
        record = StateTransitionRecord(
            investigation_id=self.investigation_id,
            from_state=self._state,
            to_state=target,
            iteration=self._iteration,
            reason=reason,
            evidence_ids=evidence_ids,
        )
        self._state = target
        self._history.append(record)
        return record
