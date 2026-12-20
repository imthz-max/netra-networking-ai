# Project state

## develop · Inference enforcement

Acceptance criteria include zero HTTP provider calls under explicit opt-in, rejection
of unknown or nonzero fees, expiry checks after quota reservation and a shared GGUF
quota across classification and structured calls. HTTP runtimes lack independent
verification and remain disabled. Offline simulation adapters are for tests only.

Verification included 293 passing pytest tests with two live tests deselected.
Ruff lint, formatting and mypy passed. No live provider or model was contacted.

## develop · Autonomous dashboard

The Overview form submits one authenticated request to the autonomous endpoint.
The dashboard displays the decision and the state for runs without a decision,
opens saved reports from history, and keeps simulations labeled. The standard
investigation API remains available.

Verification included 294 passing Python tests with two live tests deselected,
10 dashboard tests, Ruff lint and format checks, mypy, Prettier, TypeScript
and a Vite production build. The isolated wheel passed all 14 scenarios.
Headless Chrome passed desktop and mobile checks against a temporary loopback
server. The browser test intercepted the autonomous POST and supplied a persisted
simulation. A separate ASGI test ran the actual endpoint with controlled tools.
No live network probes or provider requests were used.

## Current release

2026-12-20. All phases (Phases 0–10) of the full multi-layered NETRA roadmap are complete
and verified on the USD 0.00 Option B local-first baseline.

## Phase 10 — Production Readiness (2026-12-20)

Acceptance criteria:
- Fix wheel packaging so Alembic migrations live inside the distributable `netra` package
  (`netra/database/alembic/`), update `alembic.ini` and `netra/database/migrations.py`, and
  configure Hatchling sdist exclusions in `pyproject.toml`.
- Add MacBook Air M2 (8GB unified RAM) budget presets (`Limits.macbook_air_m2()`,
  `Settings.for_macbook_air_m2()`, `config/netra.m2.toml`, and `runtime_profile` setting) plus
  automatic SQLite observation pruning (`InvestigationRepository.enforce_storage_budget()` wired
  into `Service.investigate_autonomous`).
- Provide hardened optional non-root Docker/Compose deployment files (`Dockerfile`,
  `docker-compose.yml`, `.dockerignore`).
- Expand offline release validation (`scripts/check_release.py`) to verify packaged Alembic
  migrations, prebuilt SPA static assets, legacy & `--autonomous` CLI workflows, `held_out`
  evaluation, provider/incident/audit commands, MacBook Air M2 TOML loading, and all 14
  autonomous simulation scenarios from an isolated installed wheel.
- Update complete project documentation (`README.md`, `docs/architecture.md`,
  `docs/zero-cost.md`, `docs/verification.md`) and add `tests/test_production_readiness_phase10.py`.

Files created/updated in Phase 10:
- Created: `netra/database/alembic/env.py`, `netra/database/alembic/script.py.mako`,
  `netra/database/alembic/versions/0001_phase6_initial.py`, `config/netra.m2.toml`,
  `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `docs/architecture.md`,
  `tests/test_production_readiness_phase10.py`
- Moved/Removed: top-level `migrations/` moved into `netra/database/alembic/`
- Updated: `netra/database/migrations.py`, `netra/database/repositories.py`, `netra/config.py`,
  `netra/service.py`, `alembic.ini`, `pyproject.toml`, `netra.example.toml`,
  `scripts/check_release.py`, `README.md`, `docs/zero-cost.md`, `docs/verification.md`,
  `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Bundled Alembic scripts inside `netra/database/alembic/` rather than relying on repository-root
  paths so standalone wheel installations (`pip install netra*.whl` / containers) migrate new
  SQLite databases automatically.
- Kept `netra serve` bound strictly to `127.0.0.1:8765` for local loopback security while
  configuring optional `docker-compose.yml` for non-root read-only headless monitoring (`512m`
  RAM cap, `cap_drop: ALL`, `no-new-privileges`).

Known limitations after Phase 10:
- Docker image build/run (`docker compose up`) was statically verified via packaging/hardening
  tests rather than executed against a Docker daemon in the sandbox.
- Live headless Chromium `dashboard/smoke.mjs` and the 2 opt-in `@pytest.mark.live` hardware
  smoke tests were not run against live network targets in the offline sandbox.

Verification results (recorded after final Phase 10 edits):
- `.venv/bin/python -m pytest -q -W error`: 283 passed, 2 deselected (`@pytest.mark.live`)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed (173 files)
- `.venv/bin/mypy`: passed (0 issues across 159 source files)
- `.venv/bin/python scripts/check_release.py`: offline wheel built, installed & verified
  (assets, migrations, CLI, M2 config, & all 14 autonomous scenarios passed)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 7 passed, formatted, 0 TS errors
- `.venv/bin/python -m netra --config config/netra.m2.toml status` & `--config netra.example.toml status`: exited 0

## Phase 9 — Comprehensive Evaluation & Simulation (2026-12-20)

Acceptance criteria:
- Refactor `netra/simulations.py` into `netra/simulations/` (`legacy.py` preserving baseline
  9-case `Scenario`/`Simulation` plus `scenarios.py` implementing 14 `AutonomousScenario`
  runs via `Orchestrator` and `Gateway`: healthy baseline plus DNS timeout, gateway
  unreachable, high latency, intermittent packet loss, bandwidth congestion, service
  unreachable, unexpected device appearance, conflicting evidence, multiple simultaneous
  faults, AI provider outage, invalid model output, API rate limiting, and tool execution
  failure).
- Expand `netra/evaluation/` (`datasets.py`, `metrics.py`, `runner.py`, `__init__.py`) to cover
  16 distinct networking & safety categories across strictly disjoint `development` (16 cases)
  and `held_out` (16 cases) splits while scoring intent accuracy, JSON compliance, injection
  resistance, latency, and tokens without consuming external paid quotas.
- Connect benchmark results back into router selection via `calibrate_router_from_benchmarks`,
  `apply_historical_benchmarks_to_router`, `Gateway.record_evaluation_score`, and
  `ModelPerformanceMemory` (`Service.run_capability_benchmark`), dynamically shifting
  `ModelRouter` selection toward higher-accuracy, higher-JSON-compliance local providers.
- Add adversarial prompt-injection, tool-output-injection, spend-firewall, and verifier
  integrity tests (`tests/test_evaluation_simulation_phase9.py`), plus opt-in `@pytest.mark.live`
  read-only hardware smoke tests (`tests/test_live_smoke.py`) registered in `pyproject.toml`.

Files created/updated in Phase 9:
- Created: `netra/simulations/__init__.py`, `netra/simulations/legacy.py`,
  `netra/simulations/scenarios.py`, `tests/test_evaluation_simulation_phase9.py`,
  `tests/test_live_smoke.py`
- Removed: `netra/simulations.py` (refactored into `netra/simulations/`)
- Updated: `netra/evaluation/datasets.py`, `netra/evaluation/metrics.py`,
  `netra/evaluation/runner.py`, `netra/evaluation/__init__.py`, `netra/service.py`,
  `pyproject.toml`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Preserved legacy `Scenario` (`9` values) and `Simulation` intact under
  `netra/simulations/legacy.py` so existing CLI, API `/simulations`, `/simulations/autonomous`,
  and `tests/test_simulations.py` remain 100% compatible alongside the 14-scenario
  `AutonomousSimulationRunner`.
- Registered pytest marker `live` in `pyproject.toml` with default `addopts = "-ra --strict-markers -m 'not live'"`
  so default CI/offline runs verify all 280 deterministic tests with 0 skipped assertions,
  while `pytest -m live` runs opt-in real-hardware smoke tests when `NETRA_RUN_LIVE_TESTS=1`
  and `NETRA_LIVE_CONFIG` are explicitly provided.
- Wired `Service.__init__` and `Service.run_capability_benchmark` to persist and apply historical
  `ModelPerformanceMemory` benchmarks into `Gateway`/`ModelRouter` automatically without network
  side effects.

Known limitations after Phase 9:
- The 2 live hardware smoke tests in `tests/test_live_smoke.py` are deselected by default
  (`-m 'not live'`) and require explicit `NETRA_RUN_LIVE_TESTS=1` plus an authorized
  `NETRA_LIVE_CONFIG` file to execute against live local OS interfaces/targets.
- Live free-tier external HTTP providers remain unverified in offline CI; synthetic adapter
  faults verify outage, rate-limiting, invalid JSON, and `$0.00` fallback paths deterministically.

Verification results (recorded after final Phase 9 edits):
- `.venv/bin/python -m pytest -q -W error`: 280 passed, 2 deselected (`@pytest.mark.live`)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed (171 files)
- `.venv/bin/mypy`: passed (0 issues across 156 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 7 passed, formatted, 0 TS errors
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 8 — Expanded Interfaces: CLI, FastAPI + SSE/WS, Dashboard & Telegram (2026-12-20)

Acceptance criteria:
- Refactor `netra/api.py` into `netra/api/` (`__init__.py`, `schemas.py`, `stream.py`,
  `routes.py`) preserving all baseline authenticated endpoints while adding full versioned
  Section 13 endpoints: `/status`, `/health`, `/providers/health`, `/models`, `/evaluate`,
  `/evaluations`, `/usage` (`/models/usage`), `/devices`, `/topology`, `/observations`,
  `/incidents`, `/anomalies`, `/investigations`, `/investigations/autonomous`,
  `/investigations/{id}`, `/investigations/{id}/evidence`, `/investigations/{id}/report`,
  `/investigations/{id}/cancel`, `/simulations`, `/simulations/autonomous`, `/monitoring`
  (`/monitoring/config`), `/monitoring/control`, `/audit`, `/feedback/{id}`, `/approvals`,
  `/approvals/{id}`, `/emergency-stop`, `/events`, `/stream/events` (SSE), and
  authenticated WebSocket `/api/v1/ws/events`.
- Expand `Service` (`netra/service.py`) to coordinate legacy `Store`, 18-table `Database`,
  `EventBus`, `Orchestrator`, 6-category `Memory`, and `MonitoringScheduler`.
- Expand NETRA CLI (`netra/cli/__init__.py`, `netra/__main__.py`) with `--autonomous`
  modes (`investigate`, `simulate`, `monitor --ticks`) and `devices`, `topology`,
  `incidents`, `providers`, `audit`, and `migrate-db` subcommands while preserving legacy
  commands and tests.
- Add expanded private Telegram command router and severity-filtered, duplicate-suppressed
  alert formatter (`netra/integrations/telegram/__init__.py`) covering `/start`, `/status`,
  `/health`, `/devices`, `/incidents`, `/investigate`, `/report`, `/models`, `/usage`,
  `/alerts`, and `/stop`.
- Build a responsive, accessible 6-page dark NOC React 19 + TypeScript SPA (`Overview`,
  `Topology`, `Investigations`, `Agents`, `Models`, `Settings`) compiled offline via Vite
  into `netra/static/` with strict `default-src 'self'` CSP and zero bundled tokens.

Files created/updated in Phase 8:
- Created: `netra/api/__init__.py`, `netra/api/schemas.py`, `netra/api/stream.py`,
  `netra/api/routes.py`, `netra/cli/__init__.py`, `netra/integrations/__init__.py`,
  `netra/integrations/telegram/__init__.py`, `dashboard/src/panels.tsx`,
  `tests/test_interfaces_phase8.py`
- Removed: `netra/api.py` (refactored into `netra/api/`)
- Updated: `netra/service.py`, `netra/__main__.py`, `netra/database/repositories.py`
  (`list_approvals`), `dashboard/index.html`, `dashboard/src/api.ts`,
  `dashboard/src/main.tsx`, `dashboard/src/style.css`, `dashboard/api.test.mjs`,
  rebuilt `netra/static/`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Used existing bundled React 19, `lucide-react`, `@fontsource-variable/geist`, CSS Grid/
  Container Queries, and accessible inline SVGs (interactive topology graph and metric bar
  charts) instead of adding `recharts` or `tailwindcss` packages outside `dashboard/node_modules`.
- Preserved `netra/telegram.py` legacy read-only `run_bot` + isolated `httpx` boundary
  while adding the full 11-command `TelegramCommandRouter` and alert filter under
  `netra/integrations/telegram/`.
- Preserved baseline `/api/v1/investigations`, `/api/v1/simulations`, and `/api/v1/reports/{id}`
  schemas cleanly while adding autonomous endpoints so existing clients and baseline API
  tests continue untouched.

Known limitations after Phase 8:
- Live headless Chromium `dashboard/smoke.mjs` against a listening TCP port was not
  executed in the sandboxed environment; frontend validation covers TypeScript compilation,
  Vite production bundling, Prettier formatting, Node unit tests (`api.test.mjs`), and
  in-process ASGI asset serving checks.
- Telegram remote `/investigate` execution defaults to `allow_remote_investigate=False`
  unless explicitly opted in by the caller.

Verification results (recorded after final Phase 8 edits):
- `.venv/bin/python -m pytest -q -W error`: 261 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed (167 files)
- `.venv/bin/mypy`: passed (0 issues across 152 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit` / `vite build`: 7 passed,
  formatted, 0 TS errors, built cleanly into `netra/static/`
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 7 — Autonomous Monitoring Engine (2026-12-20)

Acceptance criteria:
- Implement Layer 0 deterministic telemetry `TelemetryCollector`
  (`netra/monitoring/collector.py`) executing only passive or explicitly authorized
  checks on schedule without invoking LLMs, normalizing metrics and `NetworkObservation`
  records, computing throughput safely, and isolating live vs simulated streams.
- Implement `RollingBaseline` and `PersistedBaselineTracker`
  (`netra/monitoring/baseline.py`) computing median + MAD statistical baselines across
  metrics (`throughput_bps`, `dns_ms`, `tcp_latency_ms`, `ping_avg_ms`, `jitter_ms`) and
  persisting/reloading snapshots via Phase 6 `BaselineHistoryMemory`.
- Implement `AnomalyDetector` (`netra/monitoring/anomaly_detector.py`) with deterministic
  thresholds, duplicate alert suppression with recovery tracking, DB persistence, and
  `EventBus` event publishing respecting `AlertPreferences.min_severity`.
- Implement `IncidentCorrelator` (`netra/monitoring/correlation.py`) grouping related
  anomalies into correlated incidents, auto-closing recovered clusters, and enforcing
  investigation trigger cooldowns.
- Implement `MonitoringScheduler` (`netra/monitoring/scheduler.py`) supporting `asyncio`
  periodic scheduling and optional `APScheduler` backend (`importlib` when installed),
  `start`/`pause`/`resume`/`stop`/`run_once`, serialized ticks, emergency stop halts, and
  optional bounded autonomous `Orchestrator` triggers (`auto_investigate=True`).
- Preserve existing `netra/monitor.py`, `netra/baseline.py`, and `netra/traffic.py`.

Files created/updated in Phase 7:
- Created: `netra/monitoring/__init__.py`, `netra/monitoring/baseline.py`,
  `netra/monitoring/collector.py`, `netra/monitoring/anomaly_detector.py`,
  `netra/monitoring/correlation.py`, `netra/monitoring/scheduler.py`,
  `tests/test_monitoring_phase7.py`
- Updated: `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Kept `Monitor` (`netra/monitor.py`) and `Baseline` (`netra/baseline.py`) intact for
  baseline CLI/service compatibility while implementing the persistent `netra/monitoring/`
  engine wired directly to Phase 6 `Database` / `BaselineHistoryMemory` and `EventBus`.
- Supported optional `apscheduler.schedulers.asyncio.AsyncIOScheduler` via `importlib`
  when installed while defaulting cleanly (`backend="auto"`) to a zero-dependency `asyncio`
  periodic loop (`apscheduler` is absent from `.venv` and `pyproject.toml`).
- Kept routine monitoring 100% deterministic (verified with failing LLM mocks); only severe
  or multi-symptom correlated incidents optionally trigger bounded `Orchestrator` runs when
  `auto_investigate=True` and outside investigation cooldown.

Known limitations after Phase 7:
- `apscheduler` is not installed in `.venv` (`backend="apscheduler"` raises `RuntimeError`
  unless added explicitly); default `backend="auto"` runs via the built-in `asyncio` scheduler.
- Live Telegram alert dispatch from `CorrelatedIncident` / `MonitoringCycleOutcome` and UI
  monitoring endpoints are deferred to Phase 8.

Verification results (recorded after final Phase 7 edits):
- `.venv/bin/python -m pytest -q -W error`: 258 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed (160 files)
- `.venv/bin/mypy`: passed (0 issues across 145 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: passed
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 6 — Persistent Memory & Database Layer (2026-12-20)

Acceptance criteria:
- Implement the 18-table SQLAlchemy 2.0 ORM (`netra/database/models.py`) covering devices,
  interfaces, links, observations, baselines, anomalies, incidents, investigations, tasks,
  evidence records, agent messages, hypotheses, decisions, resolution outcomes, model
  evaluations, provider usage, audit events, and user approvals, with PostgreSQL-compatible
  dialect types and strict separation between raw evidence and AI interpretations.
- Implement Alembic schema migrations (`alembic.ini`, `migrations/env.py`,
  `migrations/versions/0001_phase6_initial.py`, `netra/database/migrations.py`) with
  fail-closed `migrate_legacy_v2_store` importing baseline `history.sqlite3` v2 data.
- Refactor `netra/memory.py` into `netra/memory/` preserving `Store`/`Entry`
  (`netra/memory/legacy.py`) while implementing all 6 memory categories (`WorkingMemory`,
  `EpisodicMemory`, `SemanticMemory`, `ProceduralMemory`, `ModelPerformanceMemory`,
  `BaselineHistoryMemory`), injection-safe SQLite FTS5 + portable ORM `MemoryRetriever`,
  and outcome-based feedback learning.
- Implement `DatabaseCheckpointStore` and `InvestigationRepository`
  (`netra/database/repositories.py`) compatible with `Orchestrator` and `Gateway`.

Files created/updated in Phase 6:
- Created: `alembic.ini`, `migrations/env.py`, `migrations/script.py.mako`,
  `migrations/versions/0001_phase6_initial.py`, `netra/database/__init__.py`,
  `netra/database/models.py`, `netra/database/session.py`,
  `netra/database/migrations.py`, `netra/database/repositories.py`,
  `netra/memory/__init__.py`, `netra/memory/legacy.py`, `netra/memory/retrieval.py`,
  `netra/memory/working.py`, `netra/memory/episodic.py`, `netra/memory/semantic.py`,
  `netra/memory/procedural.py`, `netra/memory/model_perf.py`,
  `netra/memory/baseline_store.py`, `tests/test_database_memory_phase6.py`
- Removed: `netra/memory.py` (moved to `netra/memory/legacy.py` and re-exported from
  `netra/memory/__init__.py`)
- Updated: `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Kept legacy `netra/migrations.py` (`history.sqlite3` schema v2) and `Store`/`Entry`
  intact so baseline `Service`, CLI, and `tests/test_memory.py` / `tests/test_migrations.py`
  continue unchanged, while `netra/database/` manages the expanded 18-table `netra.sqlite3`
  (or PostgreSQL URL) schema and imports baseline history cleanly via
  `migrate_legacy_v2_store`.
- Kept `Base.metadata.tables` at the exact 18 domain models and placed `semantic_memories`
  and `procedural_workflows` in auxiliary `MemoryBase.metadata` alongside the SQLite
  `memory_fts` virtual table and portable non-SQLite ORM search fallback.
- Enforced strict distinction in `EpisodicMemory` and `memory_fts`: unconfirmed historical
  hypotheses stay marked `historical_unverified=True` / `verified='0'` until verified by
  `OBSERVATIONS_VERIFIED` plus confirmed `resolved=True` feedback.

Known limitations after Phase 6:
- Sync SQLAlchemy sessions (`aiosqlite` and `psycopg` are not required/installed in `.venv`),
  with an async `Database.run_in_thread()` bridge for event-loop callers.
- PostgreSQL DDL compilation and non-SQLite `MemoryRetriever` ORM queries are tested via
  dialect compilation and `monkeypatch`, not against a live PostgreSQL daemon.
- `Service` (`netra/service.py`) and `Monitor` (`netra/monitor.py`) remain wired to legacy
  `Store` until Phases 7–8 integrate the Phase 7 collector/scheduler and Phase 8 API/CLI.

Verification results (recorded after final Phase 6 edits):
- `.venv/bin/python -m pytest -q -W error`: 255 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed (153 files)
- `.venv/bin/mypy`: passed (0 issues across 138 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: passed
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 5 — Root-Cause Analysis, Verification, Decision Engine & Reporter (2026-12-20)

Acceptance criteria:
- Implement `RootCauseAgent` (`netra/agents/root_cause.py`) synthesizing all 7 specialist
  reports into ranked competing `HypothesisRecord` items with supporting and contradicting
  evidence IDs, follow-up tool requests, missing info, and strict separation of
  `observed=False` curated knowledge (`alternative_explanations` only).
- Implement mandatory `VerificationAgent` (`netra/agents/verifier.py`) validating all
  claims against raw `ToolResult` measurements, defending against `model_copy` /
  `model_construct` bypass via `model_validate`, detecting repeat and cross-tool
  contradictions (`CONFLICTING_EVIDENCE`), raising `VerificationError` on strict rejection,
  and supporting optional independent model audit through `Gateway` where raw measurements
  and deterministic checks strictly override LLM opinions.
- Implement `decide_full` (`netra/decision.py`) returning the 13-field `FullDecision`
  contract across `OBSERVATIONS_VERIFIED`, `INSUFFICIENT_EVIDENCE`,
  `CONFLICTING_EVIDENCE`, `REJECTED`, and `human_approval_required`, while keeping legacy
  `Decision` and `decide()` intact.
- Implement `ReporterAgent` (`netra/agents/reporter.py`) generating structured
  `IncidentReport` objects and human-readable Markdown summaries citing verified evidence
  IDs and explicitly labeling `[SIMULATED DIAGNOSTICS]` vs `[LIVE READ-ONLY DIAGNOSTICS]`.
- Wire specialists, `RootCauseAgent`, bounded conflict replanning (`VERIFYING ->
  REPLANNING -> PLANNING`), `VerificationAgent`, `decide_full`, and `ReporterAgent` into
  `Orchestrator` (`netra/core/orchestrator.py`) and `PlannerAgent`.

Files created/updated in Phase 5:
- Created: `netra/agents/root_cause.py`, `netra/agents/verifier.py`,
  `netra/agents/reporter.py`, `tests/test_reasoning_phase5.py`
- Updated: `netra/decision.py`, `netra/agents/planner.py`, `netra/core/orchestrator.py`,
  `netra/agents/__init__.py`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Kept legacy `netra/verifier.py` and `decide()` in `netra/decision.py` untouched for
  existing CLI/API compatibility while adding `decide_full()` and the full Layer 3/5/6
  orchestration pipeline on `Orchestrator`.
- Enforced hard deterministic priority in `VerificationAgent.verify_with_optional_model`:
  independent verifier models only annotate notes and can never promote `REJECTED`,
  `CONFLICTING_EVIDENCE`, or `INSUFFICIENT_EVIDENCE` outcomes or overturn raw readings.
- Added bounded single-shot `VERIFYING -> REPLANNING -> PLANNING` repeat sampling inside
  `Orchestrator` and `PlannerAgent._build_replan(..., allow_repeat=True)` whenever raw
  measurements contradict across layers or runs within `max_agent_iterations`.

Known limitations after Phase 5:
- `Orchestrator` still persists checkpoints in memory (`InMemoryCheckpointStore`) and
  existing CLI/API endpoints (`netra/service.py`, `netra/api.py`, `netra/memory.py`) stay
  on legacy `Store`/`decide()` until Phase 6 (18-table SQLite/Alembic DB) and Phase 8.
- Hypothesis confidence weights remain heuristic (`confidence_type="heuristic"`) until
  calibrated against Phase 9 benchmarks; `Orchestrator(use_verifier_model=...)` defaults to
  `False` unless explicitly enabled.

Verification results (recorded after final Phase 5 edits):
- `.venv/bin/python -m pytest -q -W error`: 251 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed (137 files)
- `.venv/bin/mypy`: passed (0 issues across 124 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: passed
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 4 — Specialist Agents & Topology Representation (2026-12-19)

Acceptance criteria:
- Implement `SpecialistFinding`, `SpecialistReport`, and `SpecialistAgent` evidence-gating
  contract requiring `evidence_ids` for all live observations and keeping failed/denied
  probes strictly in `missing_evidence`.
- Implement all 7 independent specialist agents: `DiscoveryAgent` (inventory, device
  appearance/disappearance, `TopologyGraph` with `observed` vs `inferred` links, and
  optional `to_networkx_graph`), `ConnectivityAgent`, `DnsAgent` (DNS vs connectivity
  isolation), `PerformanceAgent` (latency/jitter/loss/throughput/bottlenecks), `TrafficAgent`
  (counters/sockets/spikes/incident correlation), `DefensiveSecurityAgent` (unexpected
  devices, service inventory drift, DNS divergence, zero offensive behavior), and
  `NetworkKnowledgeAgent` (`observed=False` documented procedures and prior references).
- Preserve all prior `netra/specialists.py` and `netra/traffic.py` behavior.

Files created/updated in Phase 4:
- Created: `netra/agents/specialist_base.py`, `netra/agents/discovery.py`,
  `netra/agents/connectivity.py`, `netra/agents/dns.py`, `netra/agents/performance.py`,
  `netra/agents/traffic.py`, `netra/agents/security.py`, `netra/agents/knowledge.py`
- Created: `tests/test_specialists_phase4.py`
- Updated: `netra/schemas/network.py`, `netra/schemas/__init__.py`,
  `netra/agents/__init__.py`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Built `TopologyGraph` directly on strict Pydantic `DeviceRecord` and `TopologyLink`
  contracts with explicit `link_source` (`"observed"` vs `"inferred"`) plus optional
  `to_networkx_graph()` conversion when `networkx` is present (`networkx` is not installed
  in the default `.venv`).
- Enforced strict separation in `SpecialistFinding` between live evidence-backed findings
  (`observed=True`, `evidence_ids` non-empty) and documented procedures / historical context
  in `NetworkKnowledgeAgent` (`observed=False`, `evidence_ids=()`).

Known limitations after Phase 4:
- Specialist agents run independently via `analyze_results` and async `handle()`, and are not
  yet aggregated by Phase 5 `RootCauseAgent`, `VerifierAgent`, and `FullDecision` engine.
- `networkx` is optional and absent in `.venv`; `to_networkx_graph()` returns `None` until
  installed.

Verification results (recorded after final Phase 4 edit):
- `.venv/bin/python -m pytest -q -W error`: 244 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed
- `.venv/bin/mypy`: passed (0 issues across 120 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 6 passed, formatted, 0 errors
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 3 — Agent Orchestration, Event Bus & State Machine (2026-12-19)

Acceptance criteria:
- Implement full 13-state `InvestigationStateMachine` (`IDLE` through `COMPLETED`/
  `FAILED`/`CANCELLED`) with strict transition validation and `max_agent_iterations`
  infinite-loop prevention.
- Implement typed async `EventBus` (`netra/core/event_bus.py`) and dependency-aware DAG
  `TaskManager` (`netra/core/task_manager.py`) supporting parallel waves, transient retries,
  upstream denial propagation, cycle detection, and cancellation.
- Implement `BaseAgent` (`AgentMessage`, `compress_messages` bounded context, secret
  sanitization), `SupervisorAgent` (triage, specialist selection, loop/sufficiency guards),
  `PlannerAgent` (structured JSON DAG plans + bounded replanning), and `Orchestrator`
  (global deadline, emergency stop, checkpointing, and non-replaying restart recovery).
- Preserve all prior `Investigation`, `Plan`, `Service`, `Store`, and `Monitor` compatibility.

Files created/updated in Phase 3:
- Created: `netra/core/state_machine.py`, `netra/core/event_bus.py`,
  `netra/core/task_manager.py`, `netra/core/orchestrator.py`
- Created: `netra/agents/__init__.py`, `netra/agents/base.py`,
  `netra/agents/supervisor.py`, `netra/agents/planner.py`
- Created: `tests/test_orchestration_phase3.py`
- Updated: `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Kept legacy `netra/investigation.py` and `netra/planner.py` intact for baseline CLI/API
  compatibility while building the full multi-wave orchestration stack under `netra/core/`
  and `netra/agents/` so Phases 4–6 can plug specialist analysis, verification, decisions,
  and SQLite persistence directly into `Orchestrator`.
- `Orchestrator.recover_unfinished` marks >5-minute interrupted checkpoints `FAILED`
  without replaying network probes, while leaving `WAITING_FOR_APPROVAL` checkpoints intact.
- Upstream `denied` or `approval_required` task results prevent dependent downstream tasks
  from executing rather than running on missing prerequisites.

Known limitations after Phase 3:
- `Orchestrator` currently orchestrates planning, tool execution, replanning, approvals,
  and checkpointing in memory (`InMemoryCheckpointStore`); Phase 4 specialist agents,
  Phase 5 root-cause/verification/decision engines, and Phase 6 SQLite checkpoint tables
  are not wired yet.
- Runtime `Service.investigate` and API routes still run the baseline `Investigation` flow
  until Phases 4–8 complete the full vertical stack.

Verification results (recorded after final Phase 3 edit):
- `.venv/bin/python -m pytest -q -W error`: 240 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed
- `.venv/bin/mypy`: passed (0 issues across 111 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 6 passed, formatted, 0 errors
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 2 — Networking Tool Engine & Platform Adapters (2026-12-19)

Acceptance criteria:
- Implement centralized `ToolRegistry` (`netra/tools/registry.py`) with input/output JSON
  schemas, `RiskLevel`, required permissions, supported OSes, timeout/byte bounds, error
  handling descriptors, and audit metadata for all 15 read-only diagnostic tools.
- Add macOS (`MacOSAdapter`) and Linux (`LinuxAdapter`) platform adapters with bounded
  argument-based (`shell=False`) command execution and informative missing-utility errors.
- Implement modular read-only diagnostic modules (`interfaces.py`, `connectivity.py`,
  `dns.py`, `topology.py`, `traffic.py`) covering interface details, routing tables,
  ARP caches, socket summaries, DNS/multi-resolver comparison, TCP connect, ping,
  traceroute, HTTP HEAD checks, and optional read-only `nmap`/`scapy`/`snmp`/`netmiko`/`iperf3`.
- Wire `PolicyEngine` (subnet/host/resolver authorization, single-use approvals, emergency
  stop) into `Executor` (`execute` and `run_tool`) and `Service` while preserving all prior
  `Tool`/`Evidence`/`Plan` compatibility.

Files created/updated in Phase 2:
- Created: `netra/tools/adapters/__init__.py`, `netra/tools/adapters/base.py`,
  `netra/tools/adapters/macos.py`, `netra/tools/adapters/linux.py`
- Created: `netra/tools/interfaces.py`, `netra/tools/connectivity.py`,
  `netra/tools/dns.py`, `netra/tools/topology.py`, `netra/tools/traffic.py`,
  `netra/tools/registry.py`
- Created/Updated tests: `tests/test_tools_phase2.py`, `tests/test_boundary.py`
- Updated: `netra/tools/__init__.py`, `netra/tools/contracts.py`,
  `netra/tools/executor.py`, `netra/service.py`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Kept legacy `Tool` (`INTERFACES`, `ROUTE`, `DNS`, `TCP`), `Metrics`, `Evidence`, and
  `Executor.execute(Tool)` intact until Phase 3 orchestration updates `Planner`/`Investigation`,
  while adding `ToolName`, `ToolResult`, `TOOL_REGISTRY`, and `Executor.run_tool(...)`.
- Implemented RFC 1035 pure-stdlib UDP A-record query/decoder in `netra/tools/dns.py` for
  multi-resolver comparison (`dns_compare`) without needing external DNS dependencies.
- Confined `subprocess` execution to `netra/tools/adapters/base.py` (and legacy `passive.py`)
  with `shell=False` and explicit `PATH`/`LC_ALL=C`, and confined `http_check` to `httpx`
  with `trust_env=False` and `retries=0` inside `netra/tools/connectivity.py`.

Known limitations after Phase 2:
- All Phase 2 platform parsers, sockets, DNS packets, HTTP checks, and subprocess tools
  were tested with controlled mocks; live host probes (`ping`, `traceroute`, `nmap`, `iperf3`,
  `snmpget`) and real-hardware checks remain opt-in and unexecuted.
- `scapy`, `netmiko`, `pysnmp`, `nmap`, and `iperf3` are not installed in `.venv`; those
  optional adapters report informative `unavailable` status until installed and explicitly
  authorized/approved.

Verification results (recorded after final Phase 2 edit):
- `.venv/bin/python -m pytest -q -W error`: 236 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed
- `.venv/bin/mypy`: passed (0 issues across 102 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 6 passed, formatted, 0 errors
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 1 — Universal Free AI Model Gateway & Initial Evaluation (2026-12-19)

Acceptance criteria:
- Verify current official API docs before implementing adapters (`Ollama`, `llama.cpp`,
  `Groq`, `Google Gemini`, `OpenRouter`, `Kilo AI Gateway`, `FreeAI`).
- Build a provider-independent `ProviderAdapter` contract supporting structured outputs,
  tool calls, streaming, health checks, discovery, token usage, latency, and error mapping.
- Implement verified registry parsers (`parse_openrouter_models`, `parse_ollama_tags`,
  `parse_openai_models`, `parse_gemini_models`), per-provider SQLite quotas, circuit
  breakers with jitter backoff, response caching, and loop-free `ModelRouter`.
- Enforce Option B `$0.00` controls: hosted adapters disabled unless explicitly opted in
  (`allow_hosted_free_tiers = true` + listed in `enabled_providers`) with non-expired
  terms, external secret/IP/MAC redaction, local/privacy routing, and deterministic Python fallback.
- Refactor `netra/evaluation` into a modular package adding `networking-core` capability
  benchmarks (`netra-networking-v1`) alongside preserved `netra-intent-v1` evaluations.

Files created/updated in Phase 1:
- Created: `netra/llm/base.py`, `netra/llm/circuit_breaker.py`, `netra/llm/cache.py`,
  `netra/llm/quota_manager.py`, `netra/llm/registry.py`, `netra/llm/router.py`
- Created: `netra/llm/providers/__init__.py`, `netra/llm/providers/transport.py`,
  `netra/llm/providers/python_fallback.py`, `netra/llm/providers/llama_local.py`,
  `netra/llm/providers/ollama.py`, `netra/llm/providers/openai_compat.py`,
  `netra/llm/providers/gemini.py`
- Created (replacing `netra/evaluation.py`): `netra/evaluation/__init__.py`,
  `netra/evaluation/datasets.py`, `netra/evaluation/graders.py`,
  `netra/evaluation/metrics.py`, `netra/evaluation/reports.py`, `netra/evaluation/runner.py`
- Created/Updated tests: `tests/test_providers.py`, `tests/test_router.py`,
  `tests/test_evaluation.py`, `tests/test_boundary.py`
- Updated: `netra/llm/contracts.py`, `netra/llm/gateway.py`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Confined all HTTP provider transport to `netra/llm/providers/transport.py` using `httpx`
  with `trust_env=False`, `retries=0`, no redirects, explicit loopback/official-origin
  validation, and 2 MiB bounded streaming reads—avoiding extra provider SDK dependencies.
- Enforced strict `:free` suffix + all-dimension `Decimal("0.00")` pricing checks on
  OpenRouter discovery (rejecting `"-1"` dynamic routers and `overrides`), `provider.allow_fallbacks=False`,
  and `x-goog-api-key` header auth on Gemini (never query-string keys).
- Preserved `Gateway.classify`, `_LOCAL_TERMS`, `Quota`, and `netra-intent-v1` behavior so
  existing CLI, API, and zero-cost boundary tests continue passing unmodified.

Known limitations after Phase 1:
- All Phase 1 HTTP provider contract and routing tests ran against `httpx.MockTransport`;
  no live external API quotas or local `ollama`/`llama-server`/`llama-cpp-python` weights
  were called during automated testing.
- `Kilo` and `FreeAI` `:free` model availability and dynamic aliases vary by provider account
  capacity; OpenRouter `:free` and Gemini Free Tier reserve provider training rights on free
  inputs (mitigated by `redact_for_external` and `require_privacy` local-only routing).
- `Gateway.complete` / `discover_models` / `provider_health` and `evaluate_capabilities`
  are not yet surfaced in the expanded CLI/API/dashboard routes (planned for Phase 8).

Verification results (recorded after final Phase 1 edit):
- `.venv/bin/python -m pytest -q -W error`: 231 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed
- `.venv/bin/mypy`: passed (0 issues across 91 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 6 passed, formatted, 0 errors
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0

## Phase 0 — Architecture, Schemas, Config & Policy Foundation (2026-12-19)

Acceptance criteria:
- Define normalized domain exception hierarchy and shared Layer 0–8 Pydantic v2 contracts
  (observations, devices, topology links, baselines, anomalies, agent messages, plans,
  hypotheses, 13-field decisions, approvals, usage, evaluation, and audit records).
- Expand `Settings` with validated resource limits, private subnet/host/resolver
  authorization allowlists, alert preferences, and Option B provider preferences
  (`allow_hosted_free_tiers` disabled by default) while keeping existing configs/tests intact.
- Implement centralized `PolicyEngine` (`netra/policies/`) covering `$0.00` Option B
  hosted/local term checks, target/subnet/risk authorization, single-use TTL-bounded human
  approvals, emergency stop, and secret + network-data redaction.
- Add `.env.example` and update `netra.example.toml` without hardcoding any credentials.
- Pass `pytest -q -W error`, `ruff check .`, `ruff format --check .`, strict `mypy`,
  dashboard tests, and `netra status` without regressing prior functionality.

Files created/updated in Phase 0:
- Created: `netra/core/__init__.py`, `netra/core/exceptions.py`
- Created: `netra/schemas/__init__.py`, `netra/schemas/common.py`,
  `netra/schemas/network.py`, `netra/schemas/agents.py`, `netra/schemas/governance.py`
- Created: `netra/policies/__init__.py`, `netra/policies/redaction.py`,
  `netra/policies/permissions.py`, `netra/policies/approval.py`, `netra/policies/engine.py`
- Created: `.env.example`, `tests/test_schemas.py`, `tests/test_policies.py`
- Updated: `netra/audit.py`, `netra/config.py`, `netra/policy.py`, `netra.example.toml`,
  `tests/test_audit.py`, `AGENTS.md`, `PROJECT_STATE.md`, `ROADMAP.md`

Architectural decisions:
- Option B adopted for inference policy: `$0.00` API spend ceiling remains immutable with
  no paid fallback or card requirement; hosted free-tier providers require explicit config
  opt-in plus explicit `free_until`/`verified_until` expiry deadlines and verified official
  API documentation (to be implemented behind the unified gateway in Phase 1).
- Preserved all existing `Settings`, `Targets`, `Prices`, `Terms`, and `audit` defaults/contracts
  so all 214 prior baseline tests continue to pass unmodified alongside new Phase 0 tests.
- Validated loopback local HTTP inference endpoints via strict regex rather than `urllib`
  to preserve `tests/test_boundary.py` module import restrictions.

Known limitations after Phase 0:
- Phase 0 delivers the schemas, configuration, and centralized policy foundation only;
  runtime `Gateway`, `Executor`, `Investigation`, `Store`, `Monitor`, `API`, `Dashboard`,
  and `Telegram` still run the existing baseline implementation until wired in Phases 1–8.
- No hosted provider adapters or new network probe binaries are enabled yet.
- `llama-cpp-python` is not installed in `.venv`; native GGUF inference remains mocked.

Verification results (recorded after final Phase 0 edit):
- `.venv/bin/python -m pytest -q -W error`: 222 passed (with warnings as errors)
- `.venv/bin/ruff check .`: passed
- `.venv/bin/ruff format --check .`: passed
- `.venv/bin/mypy`: passed (0 issues across 71 source files)
- `npm --prefix dashboard test` / `format:check` / `tsc --noEmit`: 6 passed, formatted, 0 errors
- `.venv/bin/python -m netra --config netra.example.toml status`: exited 0 (`max_api_spend_usd: "0.00"`, `default_engine: "python"`)

## Earlier local-baseline history (2026-12-14 to 2026-12-15)

The initial minimal local-zero-cost baseline passed Phases 0–10 on 2026-12-15 (214 Python
tests, 6 frontend tests, offline wheel check via `scripts/check_release.py`), establishing
offline GGUF SHA-256/`/dev/fd` verification, passive interface/route probes, one-shot
investigation verification, SQLite v2/FTS5 history, loopback Bearer API, and prebuilt
dashboard shell. That baseline is preserved and is being expanded across Phases 0–10 of
the full NETRA specification.
