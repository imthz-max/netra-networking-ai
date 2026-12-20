"""Reviewed offline terms and untrusted HTTP catalog metadata."""

from decimal import Decimal, InvalidOperation
from typing import Final, Literal

from netra.llm.base import ModelSpec
from netra.llm.contracts import Engine
from netra.policy import MAX_API_SPEND_USD, Prices, Terms

_ZERO: Final = Decimal("0.00")

GEMINI_CHAT_PREFIXES: Final = ("gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash")


def zero_prices() -> Prices:
    return Prices(
        input_token=_ZERO,
        output_token=_ZERO,
        request=_ZERO,
        image=_ZERO,
        internal_reasoning=_ZERO,
        cache_read=_ZERO,
        cache_write=_ZERO,
        other=_ZERO,
    )


def local_terms() -> Terms:
    return Terms(
        prices=zero_prices(),
        requires_card=False,
        paid_fallback=False,
        hard_stop=True,
        verified=True,
        delivery="local",
        verified_until=None,
        free_until=None,
    )


def unverified_terms(delivery: Literal["local", "hosted"]) -> Terms:
    """HTTP catalogs cannot prove where execution occurs or how an account is billed."""
    return Terms(
        prices=None,
        requires_card=False,
        paid_fallback=False,
        hard_stop=False,
        verified=False,
        delivery=delivery,
        verified_until=None,
        free_until=None,
    )


def _exact_zero_str(raw: object) -> Decimal | None:
    if not isinstance(raw, str):
        return None
    try:
        value = Decimal(raw)
    except InvalidOperation:
        return None
    if not value.is_finite() or value != MAX_API_SPEND_USD:
        return None
    return value


_REQUIRED_FEES: Final = frozenset(
    {
        "prompt",
        "completion",
        "request",
        "image",
        "input_cache_read",
        "input_cache_write",
        "internal_reasoning",
        "other",
    }
)


def parse_openrouter_models(payload: object) -> tuple[ModelSpec, ...]:
    """Accept only OpenRouter :free models with explicit Decimal('0') across every fee field."""
    if not isinstance(payload, dict):
        return ()
    entries = payload.get("data")
    if not isinstance(entries, list):
        return ()
    models: list[ModelSpec] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        model_id = item.get("id")
        if not isinstance(model_id, str) or not model_id.endswith(":free"):
            continue
        pricing = item.get("pricing")
        if not isinstance(pricing, dict) or not _REQUIRED_FEES.issubset(pricing):
            continue
        if pricing.get("overrides", {}) != {}:
            continue
        if any(key != "overrides" and _exact_zero_str(val) is None for key, val in pricing.items()):
            continue
        context_raw = item.get("context_length", 4096)
        context = context_raw if isinstance(context_raw, int) and context_raw >= 256 else 4096
        params = item.get("supported_parameters")
        param_set = set(params) if isinstance(params, list) else set()
        models.append(
            ModelSpec(
                provider="openrouter",
                engine="openrouter",
                model_id=model_id,
                delivery="hosted",
                context_window=context,
                supports_structured_output=(
                    "response_format" in param_set or "structured_outputs" in param_set
                ),
                supports_tools="tools" in param_set,
                supports_streaming=True,
                privacy_safe=False,
                terms=unverified_terms("hosted"),
                networking_quality=0.72,
                structured_reliability=0.75,
                tool_reliability=0.70,
            )
        )
    return tuple(models)


def parse_ollama_tags(payload: object) -> tuple[ModelSpec, ...]:
    """Parse GET /api/tags from a local loopback Ollama daemon."""
    if not isinstance(payload, dict):
        return ()
    raw_models = payload.get("models")
    if not isinstance(raw_models, list):
        return ()
    specs: list[ModelSpec] = []
    for item in raw_models:
        if not isinstance(item, dict):
            continue
        name = item.get("model") or item.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        specs.append(
            ModelSpec(
                provider="ollama",
                engine="ollama",
                model_id=name.strip(),
                delivery="local",
                context_window=8192,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=True,
                privacy_safe=False,
                terms=unverified_terms("local"),
                networking_quality=0.70,
                structured_reliability=0.80,
                tool_reliability=0.75,
            )
        )
    return tuple(specs)


def parse_openai_models(
    payload: object,
    *,
    provider: str,
    engine: Engine,
    delivery: Literal["local", "hosted"] = "hosted",
    require_free_suffix: bool = False,
) -> tuple[ModelSpec, ...]:
    """Parse OpenAI-compatible GET /models payloads with fail-closed filtering."""
    if not isinstance(payload, dict):
        return ()
    entries = payload.get("data")
    if not isinstance(entries, list):
        return ()
    terms = unverified_terms(delivery)
    specs: list[ModelSpec] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        model_id = item.get("id")
        if not isinstance(model_id, str) or not model_id.strip():
            continue
        if require_free_suffix and not model_id.endswith(":free"):
            continue
        if item.get("active") is False or "pricing" in item:
            continue
        if "whisper" in model_id.lower():
            continue
        ctx_raw = item.get("context_window", 8192)
        context = ctx_raw if isinstance(ctx_raw, int) and ctx_raw >= 256 else 8192
        specs.append(
            ModelSpec(
                provider=provider,
                engine=engine,
                model_id=model_id,
                delivery=delivery,
                context_window=context,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=True,
                privacy_safe=False,
                terms=terms,
                networking_quality=0.75 if delivery == "hosted" else 0.70,
                structured_reliability=0.82 if provider == "groq" else 0.75,
                tool_reliability=0.78 if provider == "groq" else 0.70,
            )
        )
    return tuple(specs)


def parse_gemini_models(payload: object) -> tuple[ModelSpec, ...]:
    """Parse Gemini GET /v1beta/models and identify candidate Flash chat models."""
    if not isinstance(payload, dict):
        return ()
    raw_models = payload.get("models")
    if not isinstance(raw_models, list):
        return ()
    specs: list[ModelSpec] = []
    for item in raw_models:
        if not isinstance(item, dict):
            continue
        raw_name = item.get("name")
        if not isinstance(raw_name, str) or not raw_name.startswith("models/"):
            continue
        model_id = raw_name.removeprefix("models/")
        if not model_id.startswith(GEMINI_CHAT_PREFIXES):
            continue
        methods = item.get("supportedGenerationMethods")
        if not isinstance(methods, list) or "generateContent" not in methods:
            continue
        ctx_raw = item.get("inputTokenLimit", 32768)
        context = ctx_raw if isinstance(ctx_raw, int) and ctx_raw >= 256 else 32768
        specs.append(
            ModelSpec(
                provider="gemini",
                engine="gemini",
                model_id=model_id,
                delivery="hosted",
                context_window=context,
                supports_structured_output=True,
                supports_tools=True,
                supports_streaming=False,
                privacy_safe=False,
                terms=unverified_terms("hosted"),
                networking_quality=0.80,
                structured_reliability=0.88,
                tool_reliability=0.82,
            )
        )
    return tuple(specs)
