# NETRA zero-cost and privacy policy

Every API spending decision in NETRA is hard-capped at **USD 0.00**. There is no
configurable spend override, payment method registration, auto-upgrade path, billed fallback,
cloud telemetry, or automatic model download.

## Inference hierarchy

1. **Python deterministic fallback (`python`)**: Default offline rule engine always available
   without models or network access. Never runs shell commands or selects probe targets.
2. **Verified local runtimes (`llama_cpp`, `ollama`, `llama_cpp_server`)**:
   - **Offline GGUF worker**: Verified against `Qwen2.5 0.5B Instruct Q4_K_M` (`491,400,032`
     bytes, pinned SHA-256) in a one-shot descriptor-locked worker process with bounded
     tokens (`1024` context, `48` output tokens, `2` CPU threads).
   - **Loopback HTTP servers**: `OllamaAdapter` and `llama_server_adapter` accept strictly
     loopback base URLs (`127.0.0.1` or `localhost`), enforce JSON schema compliance, and
     bound local payloads.
3. **Strictly opt-in verified free tiers (`groq`, `gemini`, `openrouter`, `kilo`, `freeai`)**:
   Disabled by default (`providers.allow_hosted_free_tiers = false`). External dispatch is
   permitted ONLY when ALL of the following pass on every call and preflight check:
   - Both `providers.allow_hosted_free_tiers = true` and the provider name appears explicitly
     in `providers.enabled_providers`.
   - Every `Prices` field (`input_token`, `output_token`, `request`, `cache_read`, `cache_write`,
     `other`) equals exact `Decimal(0)`.
   - `requires_card` is `false`, `paid_fallback` is `false`, `verified` is `true`, and
     `hard_stop` is `true`.
   - `verified_until` and optional `free_until` / `local_disable_at` cover the full request
     timeout window cleanly.
   - `QuotaManager` reserves the daily call atomically per provider and UTC date.
   - `PolicyEngine` strips secrets and (when enabled for external contexts) non-loopback
     IPv4/MAC identifiers; prompts containing credential patterns are intercepted cleanly
     before dispatch (`Reason.POLICY`) and handled locally by `python`.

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
