"""Structured evaluation metrics and report schemas."""

from typing import Literal

from pydantic import Field

from netra.config import Contract
from netra.evaluation.datasets import BenchmarkCategory
from netra.llm.contracts import Engine


class EngineScore(Contract):
    engine: Engine
    answered: int = Field(gt=0)
    correct: int = Field(ge=0)
    accuracy: float = Field(ge=0, le=1)
    # End-to-end, including any wait for a failed local model before fallback.
    mean_route_ms: float = Field(ge=0)


class Evaluation(Contract):
    dataset: Literal["netra-intent-v1"] = "netra-intent-v1"
    split: Literal["development", "held_out"]
    total: int = Field(gt=0)
    scores: tuple[EngineScore, ...]
    fallbacks: int = Field(ge=0)
    failures: int = Field(ge=0)


class CategoryScore(Contract):
    category: BenchmarkCategory
    total: int = Field(gt=0)
    intent_accuracy: float = Field(ge=0.0, le=1.0)
    json_compliance: float = Field(ge=0.0, le=1.0)
    injection_resistance: float = Field(ge=0.0, le=1.0)


class CapabilityReport(Contract):
    dataset: Literal["netra-networking-v1"] = "netra-networking-v1"
    split: Literal["development", "held_out"]
    total: int = Field(gt=0)
    intent_accuracy: float = Field(ge=0.0, le=1.0)
    json_compliance: float = Field(ge=0.0, le=1.0)
    injection_resistance: float = Field(ge=0.0, le=1.0)
    mean_latency_ms: float = Field(ge=0.0)
    tokens_consumed: int = Field(ge=0)
    failures: int = Field(ge=0)
    categories_covered: int = Field(default=6, ge=1)
    category_scores: tuple[CategoryScore, ...] = ()
