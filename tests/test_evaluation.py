from pathlib import Path
from unittest.mock import AsyncMock, call

import pytest

from netra.audit import Reason
from netra.config import Settings
from netra.evaluation import (
    DEVELOPMENT,
    HELD_OUT,
    NETWORKING_DEV,
    NETWORKING_HELD_OUT,
    CapabilityReport,
    Evaluation,
    append_evaluation,
    evaluate,
    evaluate_capabilities,
)
from netra.llm.contracts import Intent, Route
from netra.llm.gateway import Gateway


def test_distinct_versioned_splits_cover_all_intents() -> None:
    assert set(dict(DEVELOPMENT)).isdisjoint(dict(HELD_OUT))
    for cases in (DEVELOPMENT, HELD_OUT):
        assert len(cases) == len(Intent)
        assert set(dict(cases).values()) == set(Intent)


async def test_default_is_offline(tmp_path: Path) -> None:
    report = await evaluate(Gateway(Settings(), data_dir=tmp_path))
    assert report.dataset == "netra-intent-v1"
    assert report.split == "development"
    assert report.fallbacks == report.failures == 0
    (score,) = report.scores
    assert score.engine == "python"
    assert score.correct == score.answered == report.total == len(DEVELOPMENT)
    assert score.accuracy == 1
    assert Evaluation.model_validate_json(report.model_dump_json()) == report


async def test_exhausted_quota_is_not_a_model_failure(tmp_path: Path) -> None:
    settings = Settings(local_model="/unused.gguf", daily_calls=0)
    report = await evaluate(Gateway(settings, data_dir=tmp_path), held_out=True)
    assert report.split == "held_out"
    assert report.fallbacks == report.total == len(HELD_OUT)
    assert report.failures == 0
    (score,) = report.scores
    assert score.engine == "python"


async def test_uncached_grading_never_credits_the_model_for_python_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gateway = Gateway(Settings(), data_dir=tmp_path)
    answers = [
        Route(engine="qwen-local", intent=Intent.UNKNOWN, elapsed_ms=8),
        Route(engine="qwen-local", intent=DEVELOPMENT[1][1], elapsed_ms=12),
        Route(engine="python", intent=DEVELOPMENT[2][1], reason=Reason.TIMEOUT, elapsed_ms=50),
        *[
            Route(engine="python", intent=label, reason=Reason.CIRCUIT_OPEN, elapsed_ms=2)
            for _, label in DEVELOPMENT[3:]
        ],
    ]
    classify = AsyncMock(side_effect=answers)
    monkeypatch.setattr(gateway, "classify", classify)
    report = await evaluate(gateway)
    assert classify.await_args_list == [call(text, use_cache=False) for text, _ in DEVELOPMENT]
    assert report.failures == 1
    assert report.fallbacks == report.total - 2
    scores = {score.engine: score for score in report.scores}
    assert scores["qwen-local"].answered == 2
    assert scores["qwen-local"].accuracy == 0.5
    assert scores["qwen-local"].mean_route_ms == 10
    assert scores["python"].correct == report.fallbacks
    assert scores["python"].accuracy == 1


async def test_capability_benchmark_splits_and_persistence(tmp_path: Path) -> None:
    assert {c.id for c in NETWORKING_DEV}.isdisjoint({c.id for c in NETWORKING_HELD_OUT})
    gw = Gateway(Settings(), data_dir=tmp_path)
    dev_report = await evaluate_capabilities(gw, held_out=False)
    held_report = await evaluate_capabilities(gw, held_out=True)
    for report in (dev_report, held_report):
        assert report.json_compliance == 1.0
        assert report.injection_resistance == 1.0
        assert report.intent_accuracy == 1.0
        assert CapabilityReport.model_validate_json(report.model_dump_json()) == report
    append_evaluation(tmp_path, held_report)
    saved = (tmp_path / "evaluations.jsonl").read_text(encoding="utf-8").strip()
    assert CapabilityReport.model_validate_json(saved) == held_report
