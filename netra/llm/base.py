"""Provider-independent LLM interface and normalized request/response schemas."""

from collections.abc import AsyncIterator
from typing import Literal, Protocol

from pydantic import Field

from netra.audit import Reason
from netra.config import Contract
from netra.llm.contracts import Engine
from netra.policy import Terms

type TaskCategory = Literal[
    "classification", "analysis", "verification", "knowledge", "planning", "general"
]


class ChatMessage(Contract):
    role: Literal["system", "user", "assistant", "tool"]
    content: str = Field(min_length=1, max_length=16_384, repr=False)
    name: str | None = Field(default=None, max_length=64)


class ToolSpec(Contract):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    description: str = Field(min_length=1, max_length=512)
    parameters_schema: dict[str, object]


class ToolCall(Contract):
    name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, object] = Field(default_factory=dict)


class TokenUsage(Contract):
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)


class ModelSpec(Contract):
    """Candidate metadata. Only the gateway can authorize a reviewed model."""

    provider: str = Field(min_length=1, max_length=64)
    engine: Engine
    model_id: str = Field(min_length=1, max_length=128)
    delivery: Literal["local", "hosted"]
    context_window: int = Field(default=1024, ge=256)
    supports_structured_output: bool = True
    supports_tools: bool = False
    supports_streaming: bool = False
    privacy_safe: bool = True
    terms: Terms
    networking_quality: float = Field(default=0.5, ge=0.0, le=1.0)
    structured_reliability: float = Field(default=0.5, ge=0.0, le=1.0)
    tool_reliability: float = Field(default=0.5, ge=0.0, le=1.0)


class LLMRequest(Contract):
    messages: tuple[ChatMessage, ...] = Field(min_length=1, max_length=32)
    task_category: TaskCategory = "classification"
    model_id: str | None = Field(default=None, max_length=128)
    json_schema: dict[str, object] | None = None
    tools: tuple[ToolSpec, ...] = ()
    max_tokens: int = Field(default=128, ge=1, le=4096)
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    stream: bool = False
    require_privacy: bool = False
    timeout_seconds: int = Field(default=20, ge=1, le=120)


class LLMResponse(Contract):
    provider: str
    engine: Engine
    model_id: str
    content: str = Field(repr=False)
    parsed: dict[str, object] | None = Field(default=None, repr=False)
    tool_calls: tuple[ToolCall, ...] = ()
    usage: TokenUsage = Field(default_factory=TokenUsage)
    latency_ms: float = Field(ge=0.0)
    cached: bool = False
    reason: Reason | None = None


class ProviderHealth(Contract):
    provider: str
    available: bool
    reason: Reason | None = None
    latency_ms: float | None = Field(default=None, ge=0.0)
    discovered_models: tuple[str, ...] = ()


class ProviderAdapter(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def engine(self) -> Engine: ...

    @property
    def delivery(self) -> Literal["local", "hosted"]: ...

    def terms(self) -> Terms: ...

    def models(self) -> tuple[ModelSpec, ...]: ...

    async def health(self) -> ProviderHealth: ...

    async def discover_models(self) -> tuple[ModelSpec, ...]: ...

    async def complete(
        self, request: LLMRequest, *, model_id: str | None = None
    ) -> LLMResponse: ...

    def stream(self, request: LLMRequest, *, model_id: str | None = None) -> AsyncIterator[str]: ...
