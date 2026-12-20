"""The only inference task currently authorized is choosing a diagnostic category."""

from enum import StrEnum, auto
from typing import Literal

from pydantic import Field

from netra.audit import Reason
from netra.config import Contract

type Engine = Literal[
    "python",
    "qwen-local",
    "ollama",
    "llama-server",
    "groq",
    "gemini",
    "openrouter",
    "kilo",
    "freeai",
]


class Intent(StrEnum):
    DNS = auto()
    CONNECTIVITY = auto()
    PERFORMANCE = auto()
    DISCOVERY = auto()
    TRAFFIC = auto()
    SECURITY = auto()
    OVERVIEW = auto()
    UNKNOWN = auto()


class Classification(Contract):
    intent: Intent


class Route(Classification):
    engine: Engine
    reason: Reason | None = None
    elapsed_ms: float = Field(ge=0)
    cached: bool = False
