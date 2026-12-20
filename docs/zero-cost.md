# NETRA zero-cost and privacy policy

Every API spending decision in NETRA is hard-capped at **USD 0.00**. There is no
configurable spend override, payment method registration, auto-upgrade path, billed fallback,
cloud telemetry, or automatic model download.

## Inference eligibility

NETRA runs deterministic Python without credentials. For classification it can
use the offline llama.cpp worker with a configured Qwen2.5 0.5B Instruct Q4_K_M
GGUF file. The worker checks the open file's exact size (491,400,032 bytes) and
pinned SHA-256 before loading it. A missing, unverified, disabled, expired or
over-quota model falls back to Python. Interactive and structured classifier
calls, including benchmarks, share the same persistent daily GGUF allowance.
The lower of `daily_calls` and `limits.daily_provider_calls` applies.

**No HTTP inference provider is approved in this build.** Hosted and loopback
HTTP adapters have no network transport, including discovery, health checks
and streams. Existing provider settings remain readable. Opt-in flags, model
names, API keys, a local URL or a provider's own price claims cannot grant access.
The isolated GGUF worker requires no server.

Any future HTTP integration needs independent evidence for the exact runtime
and model. Hosted providers also need explicit opt-in, official terms, a hard
billing stop without a payment card, data redaction, quotas and both free-tier
and verification deadlines covering the full request. The schedule must explicitly
price input, output, requests, images, cache reads, cache writes, internal reasoning
and all other charges at exactly zero. The router checks adapter and model terms
before selection and again after quota reservation.

## Workload and MacBook Air M2 budget boundaries

- `Limits.macbook_air_m2()` (and `config/netra.m2.toml`) caps concurrency at `1`, investigation
  tokens at `2048`, max agent waves at `3`, tool timeout at `8s`, and local SQLite telemetry
  storage at `128 MB` (`InvestigationRepository.enforce_storage_budget()`).
- Routine monitoring (`netra/monitoring/`) executes Layer 0 deterministic probes with zero
  LLM calls. Only authorized targets from `Targets` / `AuthorizationScope` are ever probed.

## Optional Telegram bot

Only `.venv/bin/python -m netra telegram` communicates with `api.telegram.org` (`getUpdates`
and `sendMessage`), requiring explicit `NETRA_TELEGRAM_TOKEN` and `NETRA_TELEGRAM_USER_ID`:

- Accepts private messages exclusively from the configured numeric user ID.
- Sets `allow_paid_broadcast = false`, rate-limits responses, never requests Telegram Stars,
  stops on redirect or error, and disables remote investigations by default
  (`allow_remote_investigate=False`).
- Subject to a built-in review cutoff at **2027-03-01 00:00 UTC**.
- Never forwards raw secrets, unredacted credentials, or local tokens.
