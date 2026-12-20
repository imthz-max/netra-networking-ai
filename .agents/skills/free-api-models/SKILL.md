---
name: free-api-models
description: >-
  Use when discovering, fetching, auditing, or evaluating zero-cost API models
  or local open-weight models against official provider documentation, pricing
  schedules, rate limits, terms, expiry, and hard $0.00 spend boundaries.
---

# Fetching & Auditing Free API Models ($0.00 Hard Boundary)

Discover and verify free-tier API model catalogs and local open-weight alternatives without ever authorizing accidental spend, paid fallback, or unverified inference routes.

## Non-Negotiable Zero-Cost Invariants

- **Unknown means deny**: Never infer zero cost from `:free` model name suffixes, API keys in environment variables, self-attested HTTP responses, promotional credits, or local HTTP endpoints.
- **Exact `Decimal("0.00")` across every fee dimension**:
  - Parse all monetary strings with `decimal.Decimal` (never `float` / raw JSON numbers, where `1e-9999` underflows to `0.0`).
  - Require `type(price) is Decimal and price.is_finite() and price == Decimal("0.00")` across every fee dimension: `input_token`, `output_token`, `request`, `image`, `cache_read`, `cache_write`, `internal_reasoning`, and `other`.
  - Reject missing dimensions, non-empty conditional `overrides`, or sentinel dynamic pricing (e.g., `"-1"`).
- **Hard stop & terms verification**:
  - Deny any route requiring a credit card, credit purchase, paid subscription, automatic tier upgrade, or paid fallback on `429`/outage.
  - Require explicit `free_until` and `verified_until` timestamps covering the full call timeout window (`limit - now > timeout_window`); re-check immediately before dispatch and after quota reservation.
- **Prefer local / deterministic execution**: Always prefer in-process deterministic logic, then verified offline local weights (`O_NOFOLLOW` + exact byte size + SHA-256 over open fd via `/dev/fd/{fd}`), before considering any hosted API.
- **Project rule**: In NETRA, hosted inference stays disabled unless independent official documentation proves an unbypassable `$0.00` boundary (including ancillary fees and mid-call pricing changes) and failing-closed tests are added first.

## Official Provider Catalog Endpoints & Audit Checks

When researching or auditing candidate providers via official docs or explicit read-only catalog inspection:

1. **OpenRouter (`GET https://openrouter.ai/api/v1/models`)**
   - Inspect `data[]`: `id`, `context_length`, `architecture`, `pricing` (`prompt`, `completion`, `request`, `image`, `input_cache_read`, `input_cache_write`, `internal_reasoning`, `overrides`), `top_provider`, and `supported_parameters` (filterable via `?supported_parameters=tools,response_format`).
   - **Audit hazards**:
     - Reject `"-1"` pricing (`openrouter/auto`, dynamic routers).
     - Reject models lacking all required zero pricing strings or carrying `overrides`.
     - Verify `:free` models enforce hard fail on `429`/downtime without falling back to paid routes, note strict free limits (typically 20 RPM / 50 RPD without credit history), and verify prompt-logging/training policies before ever sending sensitive data.

2. **Google Gemini API (`GET https://generativelanguage.googleapis.com/v1beta/models`)**
   - Supports `x-goog-api-key` header (prefer header over `?key=` query string so keys cannot leak into proxy/error URLs) or `/v1beta/openai/models`.
   - **Audit hazards**: Verify billing account is unlinked (`Free Tier` only), check RPM/TPM/RPD caps per model (Flash / Flash-Lite vs Pro/media models), and account for free-tier prompt training terms and EEA/UK/Switzerland geographic restrictions.

3. **Groq (`GET https://api.groq.com/openai/v1/models`)**
   - OpenAI-compatible model listing (`Authorization: Bearer ...`).
   - **Audit hazards**: Verify org-level RPM/TPM/RPD caps in official docs; hard monthly spend limits apply to paid tiers, so audit account billing status and zero-fallback behavior carefully.

4. **Cerebras & Mistral**
   - **Cerebras**: Verify whether free access is a time-bounded trial vs perpetual free tier and inspect context/TPM limits (`https://api.cerebras.ai/v1/...`).
   - **Mistral (`La Plateforme`)**: Check RPS/RPM/TPM ceilings (e.g., 1 RPS free-mode baseline) and verify `429` stops without billing fallback.

5. **Hugging Face Inference Providers**
   - **Audit status**: Legacy free serverless LLM inference is discontinued; Inference Providers require a paid PRO subscription or loaded billing credits (returning HTTP `402` on unpaid accounts). Deny for `$0.00` hosted API inference; use Hugging Face Hub only to verify open-weight GGUF metadata, licenses, byte sizes, and publisher SHA-256 digests for offline local execution.

## Safe Catalog Fetch & Evaluation Protocol

If writing an explicit, user-authorized catalog inspection or sync utility:

- **HTTP transport hygiene**:
  - Use `httpx.AsyncHTTPTransport(trust_env=False, retries=0)` (ignore `HTTP_PROXY`/`HTTPS_PROXY`), disable redirects (`follow_redirects=False`), allow only exact HTTPS official origins, enforce strict `asyncio.timeout`, and cap response body bytes (e.g., <= 4 MiB streaming read) before `json.loads`.
  - Never expose tokens/keys in logs or exceptions (`raise RuntimeError(...) from None`), and never pass prompts or private host data when querying model lists.
- **Strict catalog schema validation**:
  - Validate fetched metadata with Pydantic `strict=True`, `extra="forbid"` (or extract explicit allowlisted fields) and parse prices strictly as `Decimal` strings (`^0(?:\.0+)?$` / `Decimal(s) == 0`).
  - Record provenance: official docs URL, verification date (`verified_until`), exact rate-limit metadata (RPM/TPM/RPD), supported capabilities (`response_format`, `tools`), and data-retention/training terms.
- **Fail-closed gating**:
  - Any HTTP error, redirect, malformed JSON, missing pricing field, expired verification timestamp, or exhausted local/remote quota must fail closed (`Reason.UNAVAILABLE` / `Reason.UNTRUSTED` / `Reason.EXPIRED` / `Reason.QUOTA`) and fall back cleanly to deterministic Python classification.
