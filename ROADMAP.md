# NETRA roadmap

Multi-phase implementation plan aligning the repository with the full NETRA
multi-layered autonomous network intelligence specification under strict `$0.00`
Option B cost controls and read-only safety defaults.

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Core exceptions, Layer 0–8 Pydantic schemas, expanded settings/limits, `.env.example`, centralized `PolicyEngine` (redaction, subnets/hosts/resolvers, single-use approvals, emergency stop, Option B `$0.00` hosted gate) | **Completed (2026-12-19)** |
| 1 | Universal free AI model gateway (`Ollama`, `llama.cpp`, verified opt-in free-tier HTTP adapters), intelligent router, quota/circuit-breaker/cache, initial evaluation framework | **Completed (2026-12-19)** |
| 2 | Networking tool engine (tool registry metadata, macOS/Linux adapters, ping, traceroute, `dnspython` multi-resolver, ARP, HTTP checks, optional opt-in read-only adapters) | **Completed (2026-12-19)** |
| 3 | Agent orchestration (`IDLE`–`CANCELLED` 13-state machine, event bus, dependency DAG task manager, `BaseAgent`, `AgentMessage`, Supervisor, Planner with bounded replanning) | **Completed (2026-12-19)** |
| 4 | Independent specialists (`Discovery` + NetworkX topology, `Connectivity`, `DNS`, `Performance`, `Traffic`, defensive `Security`, `Knowledge`) | **Completed (2026-12-19)** |
| 5 | Root-cause analysis (competing hypotheses), mandatory verification agent (contradiction detection + extra checks), full 13-field `Decision` engine, `Reporter` | **Completed (2026-12-20)** |
| 6 | Persistent memory & DB (18-table SQLAlchemy/Alembic schema with PostgreSQL compatibility + v2 migration; 6 memory categories + FTS5 retrieval + outcome feedback) | **Completed (2026-12-20)** |
| 7 | Autonomous monitoring (`Collector`, `APScheduler` scheduler, persisted baselines, statistical anomaly detection, incident correlation, duplicate suppression) | **Completed (2026-12-20)** |
| 8 | Interfaces (expanded CLI, full 18-endpoint FastAPI + SSE/WS live updates, 6-page dark React/Tailwind/Recharts dashboard, full Telegram commands & filtered alerts) | **Completed (2026-12-20)** |
| 9 | Comprehensive evaluation & simulation (13+ synthetic scenarios, 16-category benchmark dataset, router feedback scoring, security/injection tests, opt-in live smoke tests) | **Completed (2026-12-20)** |
| 10 | Production readiness (optional Docker/Compose, documentation, release/packaging checks, MacBook Air M2 budget tuning, final acceptance run) | **Completed (2026-12-20)** |

No phase may introduce mandatory paid services, silent paid fallback, unverified
endpoints, or unauthorized network scanning/configuration changes.
