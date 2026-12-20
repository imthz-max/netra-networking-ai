"""Opt-in live hardware read-only diagnostic smoke tests (explicit authorization required)."""

import os
from pathlib import Path

import pytest

from netra.config import Settings
from netra.core.orchestrator import Orchestrator
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.policy import cost_status
from netra.schemas.common import LifecycleState, VerificationStatus
from netra.tools.executor import Executor


def _require_live_settings() -> Settings:
    if os.getenv("NETRA_RUN_LIVE_TESTS") != "1":
        pytest.skip("Set NETRA_RUN_LIVE_TESTS=1 to run opt-in live hardware smoke tests.")
    cfg_raw = os.getenv("NETRA_LIVE_CONFIG")
    if not cfg_raw:
        pytest.skip("Set NETRA_LIVE_CONFIG=/path/to/config.toml to run live smoke tests.")
    cfg_path = Path(cfg_raw)
    if not cfg_path.is_file():
        pytest.skip(f"Configured NETRA_LIVE_CONFIG path does not exist: {cfg_path}")
    return Settings.load(cfg_path)


@pytest.mark.live
async def test_live_readonly_passive_overview_investigation(tmp_path: Path) -> None:
    settings = _require_live_settings()
    gateway = Gateway(settings, data_dir=tmp_path)
    executor = Executor(settings.targets, policy=gateway.policy)
    orchestrator = Orchestrator(gateway, executor, simulated=False)

    result = await orchestrator.run(Intent.OVERVIEW)
    assert result.state == LifecycleState.COMPLETED
    assert result.simulated is False
    assert result.verification is not None
    assert result.verification.status in {
        VerificationStatus.OBSERVATIONS_VERIFIED,
        VerificationStatus.INSUFFICIENT_EVIDENCE,
    }
    assert cost_status()["max_api_spend_usd"] == "0.00"


@pytest.mark.live
async def test_live_gateway_health_and_zero_cost_invariants(tmp_path: Path) -> None:
    settings = _require_live_settings()
    gateway = Gateway(settings, data_dir=tmp_path)
    status = await gateway.status()
    assert status["max_api_spend_usd"] == "0.00"
    assert status["paid_fallback"] is False
    health_items = await gateway.provider_health()
    assert health_items["python"].available
