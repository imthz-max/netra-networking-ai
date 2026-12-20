import json
import socket
from pathlib import Path

import pytest
from pydantic import ValidationError

from netra.__main__ import arguments, run
from netra.evaluation import HELD_OUT, Evaluation
from netra.llm import local


@pytest.fixture(autouse=True)
def isolated_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Unexpected network or model access")

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NETRA_LOCAL_MODEL", raising=False)
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.setenv(key, "unused-test-value")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(local, "available", forbidden)
    monkeypatch.setattr(local, "generate", forbidden)


@pytest.mark.parametrize(
    "policy,reason",
    [("local_disable_at = 2000-01-01T00:00:00Z", "expired"), ("daily_calls = 0", "quota")],
)
async def test_cli_disabled_route(
    policy: str, reason: str, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    model = tmp_path / "unused.gguf"
    model.touch()
    Path("test.toml").write_text(f'local_model = "{model}"\n{policy}')
    config = ["--config", "test.toml"]
    await run(arguments().parse_args([*config, "status"]))
    status = json.loads(capsys.readouterr().out)
    assert status["max_api_spend_usd"] == "0.00"
    assert status["hosted_inference"] is status["paid_fallback"] is False
    assert status["local_disabled_reason"] == reason
    await run(arguments().parse_args([*config, "classify", "DNS lookup failed"]))
    result = json.loads(capsys.readouterr().out)
    assert result["engine"] == "python" and result["reason"] == reason
    assert result["intent"] == "dns"


async def test_cli_budget_override_rejected_before_evaluation() -> None:
    Path("bad.toml").write_text("max_api_spend_usd = 1")
    with pytest.raises(ValidationError, match="max_api_spend_usd"):
        await run(arguments().parse_args(["--config", "bad.toml", "evaluate"]))
    assert not Path(".netra").exists()


async def test_cli_held_out_benchmark_ignores_keys(capsys: pytest.CaptureFixture[str]) -> None:
    await run(arguments().parse_args(["evaluate", "--held-out"]))
    output = capsys.readouterr()
    history = Path(".netra/evaluations.jsonl").read_text()
    assert "unused-test-value" not in output.out + output.err + history
    report = Evaluation.model_validate_json(output.out)
    assert report == Evaluation.model_validate_json(history)
    assert report.split == "held_out" and report.fallbacks == report.failures == 0
    (score,) = report.scores
    assert score.engine == "python"
    assert score.answered == score.correct == report.total == len(HELD_OUT)
