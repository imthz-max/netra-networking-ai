"""Necessary cost checks. Only the internal registry can establish model identity."""

from datetime import datetime, timedelta
from decimal import Decimal
from typing import Final, Literal

from pydantic import AwareDatetime, field_validator

from netra.audit import Reason
from netra.config import Contract

MAX_API_SPEND_USD: Final = Decimal("0.00")


class Prices(Contract):
    """All-in USD schedule. Missing dimensions and floating-point inputs are invalid."""

    input_token: Decimal
    output_token: Decimal
    request: Decimal
    image: Decimal
    internal_reasoning: Decimal
    cache_read: Decimal
    cache_write: Decimal
    other: Decimal

    @field_validator("*", mode="before")
    @classmethod
    def exact_decimal(cls, value: object) -> Decimal:
        # JSON numbers can underflow to 0.0 before Decimal validation.
        # Schedules are constructed only in trusted Python code.
        if not isinstance(value, Decimal):
            raise ValueError("Expected an exact Decimal price")
        return value


class Terms(Contract):
    prices: Prices | None
    requires_card: bool
    paid_fallback: bool
    hard_stop: bool
    verified: bool
    delivery: Literal["local", "hosted"]
    # A verified hosted schedule must always have both deadlines.
    verified_until: AwareDatetime | None
    free_until: AwareDatetime | None

    def denial(
        self, now: datetime, window: timedelta = timedelta(), *, allow_hosted: bool = False
    ) -> Reason | None:
        if (
            now.utcoffset() is None
            or window < timedelta()
            or not self.verified
            or self.prices is None
        ):
            return Reason.UNTRUSTED
        if self.requires_card:
            return Reason.CARD_REQUIRED
        if self.paid_fallback or not self.hard_stop:
            return Reason.PAID_FALLBACK
        # Keep this boundary fail-closed even for incomplete internally constructed objects.
        prices = vars(self.prices)
        if set(prices) != Prices.model_fields.keys() or any(
            type(price) is not Decimal or not price.is_finite() for price in prices.values()
        ):
            return Reason.UNTRUSTED
        if any(price != MAX_API_SPEND_USD for price in prices.values()):
            return Reason.PAID
        for limit in (self.free_until, self.verified_until):
            if limit is not None and limit - now <= window:
                return Reason.EXPIRED
        if self.delivery != "local":
            if not allow_hosted:
                return Reason.UNTRUSTED
            # Hosted free-tier terms must carry explicit expiry and verification deadlines.
            if self.free_until is None or self.verified_until is None:
                return Reason.UNTRUSTED
        return None


def cost_status() -> dict[str, str | bool]:
    return {
        "max_api_spend_usd": str(MAX_API_SPEND_USD),
        "hosted_inference": False,
        "paid_fallback": False,
        "card_required": False,
        "deterministic_available": True,
    }
