from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateTable

from netra.audit import Event, Reason
from netra.config import Settings
from netra.core.orchestrator import OrchestrationCheckpoint, Orchestrator
from netra.database import (
    Base,
    Database,
    DatabaseCheckpointStore,
    EvidenceRecordRow,
    InvestigationRepository,
    MemoryBase,
    migrate_legacy_v2_store,
)
from netra.investigation import Investigation
from netra.llm.contracts import Intent
from netra.llm.gateway import Gateway
from netra.memory import (
    BaselineHistoryMemory,
    EpisodicMemory,
    MemoryRetriever,
    ModelPerformanceMemory,
    ProceduralMemory,
    SemanticMemory,
    Store,
    WorkingMemory,
    sanitize_fts_query,
)
from netra.schemas import (
    AnomalyEvent,
    ApprovalRequest,
    ApprovalStatus,
    AuditEventRecord,
    BaselineSnapshot,
    InterfaceRecord,
    LifecycleState,
    ModelEvaluationRecord,
    NetworkObservation,
    ProviderUsageRecord,
    RiskLevel,
    Severity,
)
from netra.tools.contracts import Evidence, Metrics, Tool, ToolResult
from netra.tools.executor import Executor
from netra.tools.registry import ToolName


def test_18_tables_postgresql_ddl_and_fk_enforcement(tmp_path: Path) -> None:
    expected_tables = {
        "network_devices",
        "network_interfaces",
        "network_links",
        "network_observations",
        "monitoring_baselines",
        "anomalies",
        "incidents",
        "investigations",
        "investigation_tasks",
        "evidence_records",
        "agent_messages",
        "hypotheses",
        "decisions",
        "resolution_outcomes",
        "model_evaluations",
        "provider_usage",
        "audit_events",
        "user_approvals",
    }
    assert set(Base.metadata.tables) == expected_tables
    assert len(Base.metadata.tables) == 18

    pg = postgresql.dialect()  # type: ignore[no-untyped-call]
    for table in (*Base.metadata.sorted_tables, *MemoryBase.metadata.sorted_tables):
        ddl = str(CreateTable(table).compile(dialect=pg))
        assert table.name in ddl

    db = Database(tmp_path / "dbdir")
    assert (tmp_path / "dbdir").stat().st_mode & 0o777 == 0o700
    tables = set(inspect(db.engine).get_table_names())
    assert expected_tables.issubset(tables)
    assert "memory_fts" in tables
    assert "alembic_version" in tables

    # Foreign keys prevent orphaned child records.
    with pytest.raises(IntegrityError), db.session(write=True) as sess:
        sess.add(EvidenceRecordRow(investigation_id=uuid4(), tool="dns", status="ok"))
    db.close()


async def test_legacy_v2_migration_preserves_history_and_fails_closed(tmp_path: Path) -> None:
    class _LegacySnap:
        async def execute(self, tool: Tool) -> Evidence:
            if tool == Tool.DNS:
                return Evidence(
                    tool=tool,
                    status="ok",
                    metrics=Metrics(resolved=False, dns_ms=4),
                    simulated=True,
                )
            return Evidence(tool=tool, status="denied", simulated=True)

    store = Store(tmp_path)
    job = Investigation(
        Gateway(Settings(), data_dir=tmp_path), _LegacySnap(), simulated=True, publish=store.publish
    )
    await job.run("DNS secret-token-99")
    store.save(
        await Investigation(
            Gateway(Settings(), data_dir=tmp_path),
            _LegacySnap(),
            simulated=True,
            publish=store.publish,
        ).run("DNS check")
    )
    # Mark second investigation resolved via legacy feedback.
    recent_entries = store.recent()
    resolved_id = recent_entries[0].id
    store.feedback(resolved_id, resolved=True)
    store.close()

    db = Database(tmp_path)
    imported = migrate_legacy_v2_store(tmp_path, db)
    assert imported >= 1
    # Re-running migration is idempotent.
    assert migrate_legacy_v2_store(tmp_path, db) == 0

    repo = InvestigationRepository(db)
    loaded = repo.get_investigation(resolved_id)
    assert loaded is not None
    assert loaded.summary.state == LifecycleState.COMPLETED
    assert loaded.decision is not None
    assert loaded.outcome is not None and loaded.outcome.resolved is True
    assert "secret-token-99" not in str(loaded.model_dump_json())
    db.close()

    # Unknown legacy schema versions fail closed.
    bad_dir = tmp_path / "bad_v9"
    bad_dir.mkdir()
    bad_eng = create_engine(f"sqlite:///{bad_dir / 'history.sqlite3'}")
    with bad_eng.begin() as conn:
        conn.exec_driver_sql("PRAGMA user_version = 9")
    bad_eng.dispose()
    db_bad = Database(bad_dir)
    with pytest.raises(RuntimeError, match="Unsupported legacy history schema"):
        migrate_legacy_v2_store(bad_dir, db_bad)
    db_bad.close()


async def test_orchestrator_checkpoint_repo_topology_approvals_and_audit(tmp_path: Path) -> None:
    db = Database(tmp_path / "netra.sqlite3")
    cp_store = DatabaseCheckpointStore(db)
    repo = InvestigationRepository(db)
    settings = Settings.model_validate(
        {
            "targets": {
                "dns_name": "app.example.test",
                "service_ip": "10.0.0.10",
                "service_port": 443,
            },
            "authorization": {"allowed_hosts": ["192.168.1.1"], "allowed_resolvers": ["1.1.1.1"]},
        }
    )
    gw = Gateway(settings, data_dir=tmp_path)
    orch = Orchestrator(
        gw,
        Executor(settings.targets, policy=gw.policy),
        checkpoints=cp_store,
        simulated=True,
    )

    async def sim_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        if tool == ToolName.INTERFACES:
            return ToolResult(
                tool="interfaces",
                status="ok",
                simulated=True,
                data={
                    "interfaces_up": 1,
                    "interfaces_total": 1,
                    "bytes_sent": 500,
                    "bytes_received": 900,
                },
            )
        if tool == ToolName.ROUTE:
            return ToolResult(
                tool="route",
                status="ok",
                simulated=True,
                data={"default_route": True, "gateway_ip": "192.168.1.1"},
            )
        if tool == ToolName.DNS:
            return ToolResult(
                tool="dns",
                status="ok",
                simulated=True,
                data={"hostname": "app.example.test", "resolved": False, "dns_ms": 8.0},
            )
        if tool == ToolName.TCP:
            return ToolResult(
                tool="tcp",
                status="ok",
                simulated=True,
                data={"host": "10.0.0.10", "port": 443, "connected": True, "latency_ms": 10.0},
            )
        return ToolResult(tool=tool.value, status="ok", simulated=True, data={"ok": True})

    res = await orch.run("DNS lookup fails", step_runner=sim_runner)
    incident_id = repo.save_orchestration_result(res)
    assert incident_id is not None

    loaded = repo.get_investigation(res.investigation_id)
    assert loaded is not None
    assert loaded.decision == res.decision
    assert len(loaded.evidence) == len(res.results)
    assert loaded.hypotheses and loaded.hypotheses[0].explanation
    assert repo.list_incidents()[0].severity == Severity.WARNING
    assert len(repo.list_devices()) >= 2
    assert len(repo.list_links()) >= 1

    iface_id = repo.save_interface(
        InterfaceRecord(name="en0", is_up=True, bytes_sent=100, bytes_received=200)
    )
    assert iface_id

    approval = ApprovalRequest(
        investigation_id=res.investigation_id,
        action="nmap_discovery",
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.0/24",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    repo.save_approval(approval)
    decided = repo.decide_approval(approval.id, ApprovalStatus.APPROVED)
    assert decided.status == ApprovalStatus.APPROVED

    repo.record_audit_event(
        AuditEventRecord(
            event=Event.SUCCESS,
            reason=Reason.POLICY,
            component="database",
            investigation_id=res.investigation_id,
        )
    )
    assert len(repo.list_audit_events()) == 1
    db.close()


async def test_six_memory_categories_fts5_safety_and_feedback_learning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(tmp_path)
    working = WorkingMemory(db)
    episodic = EpisodicMemory(db)
    semantic = SemanticMemory(db)
    procedural = ProceduralMemory(db)
    model_perf = ModelPerformanceMemory(db)
    baselines = BaselineHistoryMemory(db)
    retriever = MemoryRetriever(db)

    # 1. Working memory + non-replaying stale recovery.
    now = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    stale_id = uuid4()
    wait_id = uuid4()
    working.save_checkpoint(
        OrchestrationCheckpoint(
            investigation_id=stale_id,
            correlation_id=uuid4(),
            state=LifecycleState.EXECUTING,
            iteration=1,
            intent=Intent.CONNECTIVITY,
            updated_at=now - timedelta(minutes=8),
        )
    )
    working.save_checkpoint(
        OrchestrationCheckpoint(
            investigation_id=wait_id,
            correlation_id=uuid4(),
            state=LifecycleState.WAITING_FOR_APPROVAL,
            iteration=1,
            intent=Intent.DISCOVERY,
            updated_at=now - timedelta(minutes=15),
        )
    )
    assert {cp.investigation_id for cp in working.list_active()} == {stale_id, wait_id}
    assert working.recover_stale(now=now) == (stale_id,)
    assert working.load_checkpoint(stale_id).state == LifecycleState.FAILED  # type: ignore[union-attr]
    assert (
        working.load_checkpoint(wait_id).state == LifecycleState.WAITING_FOR_APPROVAL  # type: ignore[union-attr]
    )

    # 2 & 4. Episodic memory + feedback + Procedural learning.
    settings = Settings.model_validate({"targets": {"dns_name": "app.example.test"}})
    gw = Gateway(settings, data_dir=tmp_path)
    orch = Orchestrator(gw, Executor(settings.targets, policy=gw.policy), simulated=True)

    async def dns_runner(
        tool: ToolName, params: Mapping[str, object], approval: UUID | None
    ) -> ToolResult:
        if tool == ToolName.INTERFACES:
            return ToolResult(
                tool="interfaces",
                status="ok",
                simulated=True,
                data={
                    "interfaces_up": 1,
                    "interfaces_total": 1,
                    "bytes_sent": 10,
                    "bytes_received": 20,
                },
            )
        if tool == ToolName.ROUTE:
            return ToolResult(
                tool="route",
                status="ok",
                simulated=True,
                data={"default_route": True, "gateway_ip": "192.168.1.1"},
            )
        if tool == ToolName.DNS:
            return ToolResult(
                tool="dns",
                status="ok",
                simulated=True,
                data={"hostname": "app.example.test", "resolved": False, "dns_ms": 5.0},
            )
        return ToolResult(tool=tool.value, status="ok", simulated=True, data={"ok": True})

    res = await orch.run("DNS resolver outage", step_runner=dns_runner)
    repo = InvestigationRepository(db)
    repo.save_orchestration_result(res)

    # Before feedback, episode is flagged historical_unverified=True.
    pre_hits = episodic.search_incidents("DNS")
    assert len(pre_hits) == 1
    assert pre_hits[0].historical_unverified is True
    assert not episodic.search_incidents("DNS", verified_only=True)

    # Record verified resolution outcome -> trains procedural workflow & unlocks verified_only hits.
    episodic.record_feedback(
        res.investigation_id,
        resolved=True,
        confirmed_root_cause="Upstream DNS resolver timeout",
        solution_applied="Switched to authorized backup resolver",
        notes="Confirmed with owner",
    )
    post_hits = episodic.search_incidents("Upstream resolver", verified_only=True)
    assert len(post_hits) == 1
    assert post_hits[0].historical_unverified is False
    assert repo.list_incidents()[0].status == "resolved"

    procedural.record_outcome(
        intent=Intent.DNS,
        tool_sequence=("interfaces", "dns"),
        resolved=False,
    )
    ranked = procedural.recommend_workflows(Intent.DNS)
    assert len(ranked) >= 2
    assert ranked[0].success_rate >= ranked[1].success_rate
    assert "route" in ranked[0].tool_sequence

    # 3. Semantic memory seeding & search.
    assert semantic.seed_defaults() >= 5
    sem_hits = semantic.search("NXDOMAIN resolver")
    assert sem_hits and any("DNS" in h.protocol for h in sem_hits)

    # FTS5 injection mitigation quotes tokens with AND so OR/DROP cannot widen results.
    assert sanitize_fts_query("' OR 1=1 --") == '"OR" AND "1" AND "1"'
    assert sanitize_fts_query("... *** !!!") is None
    assert retriever.search("... ***") == ()
    assert retriever.search("NXDOMAIN OR 1=1; DROP TABLE investigations;") == ()

    # 5. Model performance & usage memory ($0.00 spend enforced).
    model_perf.record_evaluation(
        ModelEvaluationRecord(
            provider="ollama",
            model_id="qwen3:1.7b",
            dataset="netra_v1",
            split="development",
            accuracy=0.92,
            json_compliance=1.0,
            mean_latency_ms=42.0,
        )
    )
    model_perf.record_usage(
        ProviderUsageRecord(
            provider="ollama",
            model_id="qwen3:1.7b",
            day_utc="2026-12-20",
            requests_count=3,
            prompt_tokens=120,
            completion_tokens=45,
            estimated_cost_usd=Decimal("0.00"),
        )
    )
    assert model_perf.quality_scores()["ollama"] == pytest.approx(0.944, abs=1e-4)
    assert model_perf.list_usage(day_utc="2026-12-20")[0].requests_count == 3

    # 6. Network baseline history memory.
    baselines.save_observation(
        NetworkObservation(category="latency", status="ok", values={"dns_ms": 14.2}, simulated=True)
    )
    baselines.upsert_baseline(
        BaselineSnapshot(
            metric="dns_ms", scope="host", sample_count=12, median_value=12.0, mad_value=2.0
        )
    )
    assert baselines.get_baseline("dns_ms") is not None
    baselines.save_anomaly(
        AnomalyEvent(
            metric="dns_ms",
            observed_value=620.0,
            baseline_value=12.0,
            severity=Severity.WARNING,
            summary="DNS latency spike",
        )
    )
    assert len(baselines.list_anomalies()) == 1
    assert len(baselines.list_observations(category="latency")) == 1

    # Portable non-SQLite / PostgreSQL fallback search works identically across ORM tables.
    monkeypatch.setattr(Database, "is_sqlite", property(lambda _self: False))
    assert retriever.search("Upstream", category="episodic", verified_only=True)
    assert retriever.search("NXDOMAIN", category="semantic", verified_only=True)
    assert retriever.search("dns", category="procedural", verified_only=True)
    db.close()
