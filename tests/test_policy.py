from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from netra.audit import Reason
from netra.config import Settings
from netra.policy import Prices, Terms, cost_status

NOW = datetime(2026, 12, 14, tzinfo=UTC)
ZERO = dict.fromkeys(Prices.model_fields, Decimal(0))


def terms(**overrides: object) -> Terms:
    return Terms.model_validate(
        {
            "prices": ZERO,
            "verified": True,
            "delivery": "local",
            "free_until": None,
            "verified_until": None,
            "requires_card": False,
            "paid_fallback": False,
            "hard_stop": True,
            **overrides,
        }
    )


@pytest.mark.parametrize("field", list(Prices.model_fields))
def test_all_dimensions_required_exact_zero(field: str) -> None:
    for cost in [Decimal("1e-9999"), Decimal("-1"), Decimal("1.23")]:
        assert terms(prices={**ZERO, field: cost}).denial(NOW) == Reason.PAID
    with pytest.raises(ValidationError):
        terms(prices={k: v for k, v in ZERO.items() if k != field})
    for invalid in [0.0, False, None, "free", Decimal("NaN"), Decimal("Infinity")]:
        with pytest.raises(ValidationError):
            terms(prices={**ZERO, field: invalid})
    with pytest.raises(ValidationError):
        terms(prices={**ZERO, "new_fee": Decimal(0)})


@pytest.mark.parametrize("field", ["verified_until", "free_until"])
def test_expiration_checked_at_use(field: str) -> None:
    schedule = terms(**{field: NOW})
    assert schedule.denial(NOW - timedelta(seconds=1)) is None
    assert schedule.denial(NOW - timedelta(seconds=1), timedelta(seconds=1)) == Reason.EXPIRED
    assert schedule.denial(NOW) == Reason.EXPIRED
    assert schedule.denial(NOW + timedelta(days=1)) == Reason.EXPIRED
    with pytest.raises(ValidationError):
        terms(**{field: NOW.replace(tzinfo=None)})


def test_denials() -> None:
    assert terms().denial(NOW) is None
    assert terms(delivery="hosted").denial(NOW) == Reason.UNTRUSTED
    assert terms(verified=False).denial(NOW) == Reason.UNTRUSTED
    assert terms(requires_card=True).denial(NOW) == Reason.CARD_REQUIRED
    assert terms(hard_stop=False).denial(NOW) == Reason.PAID_FALLBACK
    assert terms(paid_fallback=True).denial(NOW) == Reason.PAID_FALLBACK


def test_no_config_escape(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("NETRA_LOCAL_MODEL", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "do-not-log")
    monkeypatch.setenv("NETRA_MAX_API_SPEND_USD", "50")
    assert Settings.load() == Settings()
    assert cost_status()["max_api_spend_usd"] == "0.00"
    for field in ["paid_fallback", "endpoint", "api_key", "max_api_spend_usd", "model"]:
        config = tmp_path / "bad.toml"
        config.write_text(f'{field} = "do-not-log"')
        with pytest.raises(ValidationError) as error:
            Settings.load(config)
        assert "do-not-log" not in str(error.value)
    for path in ["https://fake.gguf", "//host/file.gguf", "remote:free", "model.gguf"]:
        monkeypatch.setenv("NETRA_LOCAL_MODEL", path)
        with pytest.raises(ValidationError):
            Settings.load()


def test_json_number_cannot_underflow_to_zero() -> None:
    with pytest.raises(ValidationError):
        Prices.model_validate_json(
            '{"input_token":1e-9999,"output_token":0,"request":0,'
            '"cache_read":0,"cache_write":0,"other":0}'
        )


def test_incomplete_internal_schedule_never_authorizes_dispatch() -> None:
    unvalidated = Prices.model_validate(ZERO)
    vars(unvalidated).pop("other")
    assert terms(prices=unvalidated).denial(NOW) == Reason.UNTRUSTED
