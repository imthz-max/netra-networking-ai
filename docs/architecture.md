# NETRA Architecture

NETRA separates raw host observations from AI classification and keeps every policy,
budget, and target-authorization boundary deterministic in Python.

## Layered Overview

- **Layer 0 — Telemetry & Monitoring (`netra/monitoring/`)**: Deterministic
  `TelemetryCollector`, median+MAD `RollingBaseline` / `PersistedBaselineTracker`,
  `AnomalyDetector` (duplicate suppression + recovery), `IncidentCorrelator`, and
  `MonitoringScheduler`. Routine monitoring never invokes LLMs.
- **Layer 1 — Policy & Single Model Gateway (`netra/policies/`, `netra/llm/`)**:
  Central `PolicyEngine` (spend cap, opt-in checks, secret/network redaction, single-use
  approvals, emergency stop) and `Gateway` (`ModelRouter`, `CircuitBreaker`, `ResponseCache`,
  atomic SQLite `QuotaManager`, and deterministic `PythonFallbackAdapter`).
- **Layer 2 — Orchestration & Planning (`netra/core/`, `netra/agents/supervisor.py`,
  `netra/agents/planner.py`)**: 13-state `InvestigationStateMachine` (`IDLE` through
  `COMPLETED` / `FAILED` / `CANCELLED`), checkpoint persistence (`DatabaseCheckpointStore`),
  bounded `EventBus`, DAG `TaskManager` with retry policies, and `SupervisorAgent`/`PlannerAgent`
  supporting bounded multi-wave replanning.
- **Layer 3 — Diagnostic Tools (`netra/tools/`)**: Allowlisted macOS (`darwin`) and Linux
  (`linux`) adapters for passive inspection (`interfaces`, `route`, `arp`, `sockets`) and
  explicitly authorized read-only checks (`dns`, `dns_compare`, `tcp`, `ping`, `traceroute`,
  `http_check`), plus restricted opt-in wrappers requiring explicit user approval.
- **Layer 4 — Specialist Agents (`netra/agents/`)**: `DiscoveryAgent` (building
  `TopologyGraph`), `ConnectivityAgent`, `DnsAgent`, `PerformanceAgent`, `TrafficAgent`,
  `DefensiveSecurityAgent`, and `NetworkKnowledgeAgent`. Only `NetworkKnowledgeAgent` emits
  reference context (`observed=False`), isolated from factual claims.
- **Layer 5 — Root Cause & Mandatory Verification (`netra/agents/root_cause.py`,
  `netra/agents/verifier.py`)**: `RootCauseAgent` synthesizes competing hypotheses from
  verified observations; `VerificationAgent` validates evidence UUIDs, raw measurement
  consistency, live/simulated isolation, and cross-tool contradictions before any report
  leaves the pipeline.
- **Layer 6 — Decision & Reporting (`netra/decision.py`, `netra/agents/reporter.py`)**:
  `decide_full()` emits the 13-field `FullDecision` separating confirmed facts, suspected
  causes, missing evidence, contradictions, and next steps; `ReporterAgent` renders sanitized
  markdown/text reports explicitly tagged `[SIMULATED DIAGNOSTICS]` or `[LIVE READ-ONLY DIAGNOSTICS]`.
- **Layer 7 — Memory & 18-Table Database (`netra/database/`, `netra/memory/`)**:
  SQLAlchemy 2.0 + packaged Alembic (`netra/database/alembic/`) managing 18 core tables
  (SQLite WAL default + optional PostgreSQL) plus 6 memory categories (`WorkingMemory`,
  `EpisodicMemory`, `SemanticMemory`, `ProceduralMemory`, `ModelPerformanceMemory`,
  `BaselineHistoryMemory`), SQLite FTS5 `MemoryRetriever`, and storage budget enforcement.
- **Layer 8 — Interfaces (`netra/cli/`, `netra/api/`, `netra/integrations/telegram/`,
  `dashboard/`)**: Autonomous + legacy CLI commands, 18+ authenticated FastAPI routes with
  SSE & WebSocket live streams, prebuilt React 19 + TypeScript dark NOC dashboard, and
  private 11-command Telegram interface.

## Key Trust Boundaries

1. **Zero-Spend Model Firewall**: `Gateway` is the sole inference choke point. Hosted adapters
   require explicit config opt-in (`providers.allow_hosted_free_tiers = true` + listed in
   `providers.enabled_providers`), verified `$0.00` prices across every fee dimension, and
   non-expired verification windows. Any failure or secret detection falls back to `python`.
2. **Read-Only Network Scope**: Targets come strictly from validated TOML configuration and
   `AuthorizationScope` allowlists, never from model text or diagnostic banners.
3. **Simulation Isolation**: Synthetic `ToolResult(simulated=True)` records cannot mix with
   live observations (`VerificationStatus.REJECTED`) and always badge outputs as simulated.
