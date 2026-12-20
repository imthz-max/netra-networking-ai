# Verifying NETRA (simulations, benchmarks, & release)

All standard tests run offline without credentials, paid accounts, or live external targets.

## Routine verification suite

```sh
.venv/bin/python -m netra status
.venv/bin/python -m netra --config config/netra.m2.toml status
.venv/bin/python -m netra --config netra.example.toml evaluate --held-out
.venv/bin/python -m netra simulate multiple --autonomous
.venv/bin/python -m pytest -q -W error
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
```

By default `pyproject.toml` sets `addopts = "-ra --strict-markers -m 'not live'"` so the
offline suite verifies deterministic behavior without hitting external hosts or consuming
free-tier quotas.

## Simulation scenarios

- **Legacy CLI (`netra simulate SCENARIO`)**: Covers 9 single-pass scenarios (`healthy`,
  `dns_failure`, `dns_timeout`, `service_refused`, `slow_lookup`, `high_latency`, `offline`,
  `multiple`, `tool_failure`).
- **Autonomous multi-agent suite (`AutonomousSimulationRunner` / `test_evaluation_simulation_phase9.py`)**:
  Verifies **14** end-to-end `Orchestrator` + `Gateway` scenarios: `healthy`, `dns_timeout`,
  `gateway_unreachable`, `high_latency`, `intermittent_packet_loss`, `bandwidth_congestion`,
  `service_unreachable`, `unexpected_device_appearance`, `conflicting_evidence`,
  `multiple_faults`, `ai_provider_outage`, `invalid_model_output`, `api_rate_limiting`, and
  `tool_execution_failure`.

## 16-category benchmarks & router feedback

`netra/evaluation/` provides disjoint `NETWORKING_DEV` (16 cases) and `NETWORKING_HELD_OUT`
(16 cases) across 16 networking & security categories (`osi`, `tcp_ip`, `dns`, `routing`,
`subnetting`, `icmp`, `http_tls`, `latency_jitter`, `packet_loss`, `throughput_congestion`,
`arp_discovery`, `wifi_link`, `device_inventory`, `incident_triage`,
`tool_output_injection`, `prompt_injection`). `calibrate_router_from_benchmarks()` updates
`Gateway.record_evaluation_score()` and persists records into `ModelPerformanceMemory` so
`ModelRouter` ranks higher-accuracy local adapters automatically.

## Opt-in live hardware smoke tests

Live tests in `tests/test_live_smoke.py` require BOTH explicit env opt-in AND an authorized
TOML configuration:

```sh
NETRA_RUN_LIVE_TESTS=1 NETRA_LIVE_CONFIG=/path/to/authorized.toml \
  .venv/bin/python -m pytest -m live -W error
```

## Dashboard verification

```sh
cd dashboard
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run format:check
./node_modules/.bin/tsc -p tsconfig.json --noEmit
npm run build
```

For the browser check, run `node dashboard/smoke.mjs` from the project root
with Chrome installed, a temporary loopback NETRA instance, and its
`NETRA_API_TOKEN` in the environment. Set `NETRA_TEST_PORT` if the test
instance uses a different port. This check writes simulation history. It
intercepts the Investigate submission and substitutes an autonomous simulation
before any live tool can run. The separate test in `tests/test_api.py` exercises
the real autonomous endpoint using controlled tool outputs.

## Offline wheel & release verification

Alembic migration scripts are bundled inside the package (`netra/database/alembic/`), and
the prebuilt SPA lives under `netra/static/`. From the repository root:

```sh
.venv/bin/python scripts/check_release.py
```

`scripts/check_release.py` builds the `.whl` offline, verifies bundled migrations & static
assets and zero leaked credentials/caches, installs into a clean isolated virtualenv using
`uv.lock`, exercises legacy & autonomous CLI commands (`status`, `simulate`, `simulate --autonomous`,
`evaluate --held-out`, `providers`, `incidents`, `audit`, `config/netra.m2.toml`), and runs all
14 autonomous simulation scenarios inside the installed package.

## Backup, storage budget & recovery

1. Stop `serve`, `monitor`, `shell`, and optional `telegram` processes before copying `.netra/`.
2. Back up `.netra/` (containing `netra.sqlite3`, `usage.sqlite3`, and `evaluations.jsonl`)
   to access-controlled storage separately from TOML configs and env secrets.
3. Database migrations run automatically on startup via packaged Alembic revisions; legacy
   v2 `history.sqlite3` records import cleanly via `.venv/bin/python -m netra migrate-db`.
4. `InvestigationRepository.enforce_storage_budget()` trims oldest telemetry observations when
   SQLite exceeds `limits.max_stored_evidence_mb` (`128 MB` on MacBook Air M2).
