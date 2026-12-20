# NETRA

Local-first, multi-layered autonomous network intelligence for Python 3.12+ (macOS and Linux).
The API spend ceiling is fixed at **$0.00** with Option B controls, strict read-only host
diagnostics, and evidence-grounded verification. No account, payment card, paid fallback,
or model download is required.

## Quick start (macOS / Linux)

From this directory with Python 3.12+ and `uv` installed:

```sh
uv sync --locked --python 3.12
.venv/bin/python -m netra status
.venv/bin/python -m netra classify "Why is my internet slow?"
.venv/bin/python -m netra evaluate --held-out
```

Or use `python3.12 -m venv .venv && .venv/bin/python -m pip install .` for a runtime-only install.
Run commands from the same working directory so `.netra/netra.sqlite3` history and UTC-day
quotas stay consistent. Never place credentials in prompts or CLI arguments.

### Configuration and MacBook Air M2 budget tuning

- [netra.example.toml](netra.example.toml) shows the balanced default configuration.
- [config/netra.m2.toml](config/netra.m2.toml) (and `Settings.for_macbook_air_m2()`) tunes
  concurrency (`max_concurrent_investigations = 1`), context/token limits (`2048` investigation /
  `1024` GGUF worker), agent waves (`max_agent_iterations = 3`), tool timeout (`8s`), and
  SQLite observation retention (`max_stored_evidence_mb = 128`) for 8GB Apple Silicon laptops.
- Pass `--config PATH` before any subcommand (`--config config/netra.m2.toml`).

## Inference policy ($0.00 hard ceiling)

Python deterministic rules run by default across interactive runs, monitoring, and benchmarks.
Paid API fallback does not exist anywhere in the codebase. See [docs/zero-cost.md](docs/zero-cost.md)
for full Option B controls:

1. **Deterministic Python (`python`)**: Always available offline with zero external calls.
2. **Local models (`llama_cpp`, `ollama`, `llama_cpp_server`)**: Verified SHA-256 local GGUF
   worker (`Qwen2.5 0.5B Instruct Q4_K_M`) or explicit loopback HTTP endpoints (`127.0.0.1` / `localhost`).
3. **Strictly opt-in verified hosted free tiers (`groq`, `gemini`, `openrouter`, `kilo`, `freeai`)**:
   Disabled by default. Requires BOTH `providers.allow_hosted_free_tiers = true` AND explicit
   provider membership in `providers.enabled_providers`, verified finite `$0.00` terms across
   every fee dimension, explicit verification/expiry timestamps, daily quotas, secret/IP/MAC
   redaction prior to dispatch, and privacy rejection of sensitive prompts.

## Multi-agent investigation, memory & monitoring

- **Orchestrator & Specialists**: Runs an audited 13-state `InvestigationStateMachine`,
  dependency DAG `TaskManager`, bounded replanning (`SupervisorAgent` + `PlannerAgent`),
  7 specialist analyzers (`Discovery`, `Connectivity`, `DNS`, `Performance`, `Traffic`,
  `DefensiveSecurity`, `NetworkKnowledge`), competing `RootCauseAgent`, mandatory
  `VerificationAgent` (separating raw observations from inferences and rejecting ungrounded
  claims), 13-field `FullDecision` engine, and `ReporterAgent`. See [docs/architecture.md](docs/architecture.md).
- **18-table Persistence & 6 Memory Categories**: SQLAlchemy 2.0 + Alembic migrations
  (SQLite WAL default + optional PostgreSQL `NETRA_DB_URL`), legacy v2 store migration
  (`migrate-db`), SQLite FTS5 `MemoryRetriever`, and `ModelPerformanceMemory` benchmark
  feedback calibrating `ModelRouter`.
- **Autonomous Layer 0 Monitoring**: Median + MAD statistical baselines, duplicate suppression
  with recovery tracking, incident correlation, cooldowns, and emergency stop support.

## CLI commands

```sh
.venv/bin/python -m netra status
.venv/bin/python -m netra investigate "Why is my internet slow?" --autonomous
.venv/bin/python -m netra simulate dns_failure --autonomous
.venv/bin/python -m netra monitor --autonomous --ticks 5
.venv/bin/python -m netra devices
.venv/bin/python -m netra topology
.venv/bin/python -m netra incidents
.venv/bin/python -m netra providers
.venv/bin/python -m netra audit
.venv/bin/python -m netra migrate-db
.venv/bin/python -m netra feedback <INVESTIGATION_UUID> resolved
.venv/bin/python -m netra shell
```

## Dashboard & FastAPI (loopback-only)

```sh
.venv/bin/python -m netra serve
```

Set `NETRA_API_TOKEN` (32+ visible ASCII characters without spaces) or enter it interactively.
Open `http://127.0.0.1:8765` to inspect the 6-page dark React + TypeScript NOC dashboard
(`Overview`, `Topology`, `Investigations`, `Agents`, `Models`, `Settings`), SSE/WebSocket
live event streams, and simulation runner. All `/api/v1/*` data endpoints require bearer
authentication and bind exclusively to `127.0.0.1:8765`. Do not expose or reverse-proxy it.

## Optional private Telegram bot

Only if you explicitly configure `NETRA_TELEGRAM_TOKEN` and `NETRA_TELEGRAM_USER_ID` for
an existing private bot:

```sh
.venv/bin/python -m netra telegram
```

Supports 11 private commands (`/start`, `/status`, `/health`, `/devices`, `/incidents`,
`/investigate`, `/report`, `/models`, `/usage`, `/alerts`, `/stop`), severity-filtered
duplicate-suppressed alerts, optional remote investigations (`allow_remote_investigate=False`
by default), and a built-in review cutoff (`2027-03-01 UTC`). See [docs/zero-cost.md](docs/zero-cost.md).

## Optional Docker deployment

[Dockerfile](Dockerfile) and [docker-compose.yml](docker-compose.yml) provide a hardened
non-root container (`USER 10001`, `read_only: true`, `cap_drop: ALL`, `mem_limit: 512m`)
for headless monitoring and persistent state:

```sh
docker compose up -d --build
```

For full macOS host Wi-Fi/routing visibility and direct loopback dashboard access at
`http://127.0.0.1:8765`, run `.venv/bin/python -m netra serve` natively on the host.

## Developer checks

```sh
.venv/bin/python -m pytest -q -W error
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/python scripts/check_release.py
npm --prefix dashboard test && npm --prefix dashboard run format:check
```

See [docs/verification.md](docs/verification.md), [PROJECT_STATE.md](PROJECT_STATE.md),
and [ROADMAP.md](ROADMAP.md) for scenario coverage, benchmark splits, opt-in live tests,
and backup/restore instructions.
