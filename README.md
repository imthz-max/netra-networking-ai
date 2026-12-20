# NETRA · Network Intelligence

NETRA helps you diagnose network problems on macOS and Linux. It collects read-only
observations, checks competing explanations against the evidence, and reports what
it confirmed, what remains uncertain, and what to check next.

The default setup runs locally with Python 3.12+ and SQLite. You can try a simulated
outage without a model download, API key, payment card, or live network probes.

[Quick start](#quick-start) · [Architecture](docs/architecture.md) · [Verification](docs/verification.md) · [Roadmap](ROADMAP.md)

## Quick start

With Git, Python 3.12+ and `uv` installed, run these commands in Terminal.
If you already cloned NETRA, start inside that folder at the `uv sync` step.

```sh
git clone https://github.com/imthz-max/netra-networking-ai.git
cd netra-networking-ai
uv sync --locked --python 3.12
.venv/bin/python -m netra status
.venv/bin/python -m netra simulate dns_failure --autonomous
```

Check that status shows `max_api_spend_usd` of `0.00` and `hosted_inference` set to
`false`. The DNS report is labeled as simulated. It describes a synthetic failure
and says nothing about your current connection.

To explore the dashboard, run `.venv/bin/python -m netra serve` from the same
directory and follow the token prompt. Leave Terminal running and open
[127.0.0.1:8765](http://127.0.0.1:8765). Press Ctrl+C to stop the server.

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

## Inference and cost

The project targets **$0.00 in API spending**. Keep hosted providers disabled
for strict zero-cost operation. The default configuration uses deterministic
Python and can use a local, checksum-verified GGUF model if configured.

```toml
[providers]
allow_hosted_free_tiers = false
enabled_providers = ["python", "llama_cpp"]
```

Optional HTTP adapters support Ollama and llama.cpp on loopback. Use only a
local runtime you control that processes requests on-device.

Hosted adapters require explicit opt-in. The current registry can assign
zero prices and a shared review deadline without verifying every model's fees
or account-specific terms. A free label or dashboard spending cap cannot
guarantee that an external provider will never charge you. See the
[policy design](docs/zero-cost.md) for the intended checks.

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

Run live diagnostics only on systems you are authorized to check. The dashboard's
Overview form uses the standard investigation workflow. Use the CLI with
`--autonomous` to run a multi-agent investigation.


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
.venv/bin/python -m netra feedback "$INVESTIGATION_UUID" resolved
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

## Branches

| Branch | Purpose |
| --- | --- |
| `main` | Current baseline and documentation |
| `develop` | Integration branch for upcoming changes |
| `release/v0.1.0` | Original v0.1.0 snapshot before the README update |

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
