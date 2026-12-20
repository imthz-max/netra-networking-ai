# Working on NETRA

Read PROJECT_STATE.md and ROADMAP.md and inspect current changes before each phase.
Preserve user work. Set acceptance criteria and record actual tests and limitations
before progressing. Run .venv/bin/python -m pytest, .venv/bin/ruff check ., .venv/bin/ruff
format --check . and .venv/bin/mypy. Use Python 3.12+, strict types and Pydantic.

## Invariants

* API spend is always USD 0.00. No configurable override, payment method, credit-funded
  trial, automatic upgrade, paid fallback, mandatory hosted service or subscription.
* Every inference path including benchmarks goes through the single gateway. No keys,
  model name suffixes or self-attested prices confer trust. Hosted free-tier adapters
  require explicit opt-in (`providers.allow_hosted_free_tiers = true` and provider in
  `providers.enabled_providers`), verified official documentation, exact USD 0.00
  prices across every fee dimension, explicit verification/expiry timestamps, quotas
  and prompt/network-data redaction. Unknown means deny. Always fall back to verified
  local models (`Ollama` / `llama.cpp`) then deterministic Python.
* Use official documentation before integrating providers. Never log prompts, raw
  tool output, untrusted strings or credentials. No remote telemetry.
* Read-only diagnostics only. No implicit network authorization. Avoid active discovery,
  packet capture, configuration changes and arbitrary commands. Do not run live probes
  without explicit authorization. Test with controlled observations. No automatic
  network configuration changes in version 1.
* Keep evidence separate from inference. Never invent observations or treat generated
  text as a command, an established fact or an authorization. Label simulations.
