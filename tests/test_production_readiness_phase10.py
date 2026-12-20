"""Phase 10 production readiness tests: M2 tuning, storage budget, packaging, & Docker."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from netra.config import Limits, Settings
from netra.database import Database, InvestigationRepository
from netra.database.models import NetworkObservationRow
from netra.policy import cost_status

_ROOT = Path(__file__).resolve().parents[1]


def test_macbook_air_m2_budget_preset_and_toml_configs() -> None:
    preset_limits = Limits.macbook_air_m2()
    assert preset_limits.max_concurrent_investigations == 1
    assert preset_limits.tokens_per_investigation <= 2048
    assert preset_limits.max_stored_evidence_mb <= 128

    preset_settings = Settings.for_macbook_air_m2()
    assert preset_settings.runtime_profile == "macbook_air_m2"
    assert preset_settings.providers.allow_hosted_free_tiers is False
    assert cost_status()["max_api_spend_usd"] == "0.00"

    m2_toml = _ROOT / "config" / "netra.m2.toml"
    assert m2_toml.is_file()
    loaded_m2 = Settings.load(m2_toml)
    assert loaded_m2.runtime_profile == "macbook_air_m2"
    assert loaded_m2.limits.max_stored_evidence_mb == 128
    assert loaded_m2.providers.allow_hosted_free_tiers is False

    example_toml = _ROOT / "netra.example.toml"
    loaded_example = Settings.load(example_toml)
    assert loaded_example.providers.allow_hosted_free_tiers is False


def test_repository_enforces_storage_budget_by_pruning_old_observations(tmp_path: Path) -> None:
    db = Database(tmp_path)
    repo = InvestigationRepository(db)
    now = datetime.now(UTC)
    with db.session(write=True) as sess:
        for idx in range(150):
            sess.add(
                NetworkObservationRow(
                    id=uuid4(),
                    timestamp=now - timedelta(minutes=150 - idx),
                    category="telemetry",
                    status="ok",
                    values_json={"latency_ms": float(idx)},
                    simulated=True,
                )
            )

    db_file = tmp_path / "netra.sqlite3"
    assert db_file.is_file()
    assert repo.enforce_storage_budget(128) == 0

    oversized_dummy = tmp_path / "oversized.bin"
    oversized_dummy.write_bytes(b"0" * (17 * 1024 * 1024))
    deleted = repo.enforce_storage_budget(16, db_path=oversized_dummy, retain_observations=100)
    assert deleted == 50

    with db.session() as sess:
        remaining = sess.query(NetworkObservationRow).count()
    assert remaining == 100
    db.close()


def test_release_packaging_assets_and_optional_docker_hardening() -> None:
    alembic_dir = _ROOT / "netra" / "database" / "alembic"
    assert (alembic_dir / "env.py").is_file()
    assert (alembic_dir / "script.py.mako").is_file()
    assert (alembic_dir / "versions" / "0001_phase6_initial.py").is_file()
    assert (_ROOT / "netra" / "static" / "index.html").is_file()

    dockerfile = (_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "NETRA_API_TOKEN" not in dockerfile

    compose = (_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "ALL" in compose
    assert "mem_limit: 512m" in compose

    dockerignore = (_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".venv", ".uv-cache", ".netra", "*.sqlite3", "*.gguf", ".env"):
        assert pattern in dockerignore
