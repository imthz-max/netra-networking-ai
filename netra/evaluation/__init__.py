"""Offline intent and 16-category networking model evaluation framework."""

from netra.evaluation.datasets import (
    BENCHMARK_CATEGORIES,
    DEVELOPMENT,
    HELD_OUT,
    NETWORKING_DEV,
    NETWORKING_HELD_OUT,
    BenchmarkCategory,
    NetworkingBenchmarkCase,
)
from netra.evaluation.graders import (
    grade_injection_resistance,
    grade_intent,
    grade_json_compliance,
)
from netra.evaluation.metrics import (
    CapabilityReport,
    CategoryScore,
    EngineScore,
    Evaluation,
)
from netra.evaluation.reports import append_evaluation
from netra.evaluation.runner import (
    apply_historical_benchmarks_to_router,
    calibrate_router_from_benchmarks,
    evaluate,
    evaluate_capabilities,
)
from netra.llm.contracts import Engine

__all__ = [
    "BENCHMARK_CATEGORIES",
    "BenchmarkCategory",
    "CapabilityReport",
    "CategoryScore",
    "DEVELOPMENT",
    "Engine",
    "EngineScore",
    "Evaluation",
    "HELD_OUT",
    "NETWORKING_DEV",
    "NETWORKING_HELD_OUT",
    "NetworkingBenchmarkCase",
    "append_evaluation",
    "apply_historical_benchmarks_to_router",
    "calibrate_router_from_benchmarks",
    "evaluate",
    "evaluate_capabilities",
    "grade_injection_resistance",
    "grade_intent",
    "grade_json_compliance",
]
