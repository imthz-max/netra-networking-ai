"""Alembic schema management and safe baseline v2 history migration."""

import sqlite3
from datetime import datetime
from pathlib import Path
from uuid import UUID

from alembic import command
from alembic.config import Config
from sqlalchemy import URL, Connection, Engine, create_engine

from netra.database.models import (
    AgentMessageRow,
    DecisionRow,
    EvidenceRecordRow,
    InvestigationRow,
    ResolutionOutcomeRow,
)
from netra.database.session import Database, ensure_utc
from netra.decision import Decision
from netra.investigation import Observations, Stage, Update
from netra.policies.redaction import redact_text

_ALEMBIC_DIR = Path(__file__).resolve().with_name("alembic")


def _alembic_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(_ALEMBIC_DIR))
    cfg.set_main_option("path_separator", "os")
    return cfg


def ensure_sqlite_fts5(connection: Connection) -> None:
    """Create the SQLite FTS5 memory search table when absent."""
    if connection.dialect.name != "sqlite":
        return
    connection.exec_driver_sql(
        "CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts "
        "USING fts5(category UNINDEXED, item_id UNINDEXED, title, content, verified UNINDEXED)"
    )


def upgrade_database(engine: Engine) -> None:
    """Apply Alembic migrations up to head using the provided SQLAlchemy Engine."""
    cfg = _alembic_config()
    with engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")
        ensure_sqlite_fts5(connection)


def migrate_legacy_v2_store(legacy_dir: Path, db: Database) -> int:
    """Idempotently import baseline v2 history.sqlite3 records into the 18-table database."""
    legacy_path = legacy_dir / "history.sqlite3"
    if not legacy_path.exists():
        return 0

    legacy_engine = create_engine(
        URL.create("sqlite", database=str(legacy_path)),
        hide_parameters=True,
    )
    imported = 0
    try:
        with legacy_engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA query_only = ON")
            try:
                version = int(conn.exec_driver_sql("PRAGMA user_version").scalar_one())
            except sqlite3.Error as exc:
                raise RuntimeError("Failed reading legacy history schema version") from exc
            if version == 0:
                return 0
            if version not in (1, 2):
                raise RuntimeError(f"Unsupported legacy history schema version: {version}")

            inv_rows = conn.exec_driver_sql(
                "SELECT id, updated, stage, outcome FROM investigations"
            ).all()
            update_rows = conn.exec_driver_sql(
                "SELECT id, investigation_id, payload FROM updates"
            ).all()
            obs_rows = conn.exec_driver_sql(
                "SELECT investigation_id, payload FROM observations"
            ).all()
            dec_rows = conn.exec_driver_sql("SELECT investigation_id, payload FROM decisions").all()
    finally:
        legacy_engine.dispose()

    obs_map = {UUID(str(row[0])): Observations.model_validate_json(str(row[1])) for row in obs_rows}
    dec_map = {UUID(str(row[0])): Decision.model_validate_json(str(row[1])) for row in dec_rows}

    stage_to_state = {
        Stage.PLANNING.value: "planning",
        Stage.EXECUTING.value: "executing",
        Stage.VERIFYING.value: "verifying",
        Stage.COMPLETED.value: "completed",
        Stage.FAILED.value: "failed",
        Stage.CANCELLED.value: "cancelled",
    }

    with db.session(write=True) as sess:
        for inv_id_raw, updated_raw, stage_raw, outcome_raw in inv_rows:
            inv_id = UUID(str(inv_id_raw))
            if sess.get(InvestigationRow, inv_id) is not None:
                continue

            obs = obs_map.get(inv_id)
            dec = dec_map.get(inv_id)
            updated_dt = ensure_utc(ensure_datetime(str(updated_raw)))
            intent_str = obs.route.intent.value if obs else "overview"
            state_str = stage_to_state.get(str(stage_raw), "failed")
            simulated_flag = obs.simulated if obs else False

            inv_row = InvestigationRow(
                id=inv_id,
                correlation_id=inv_id,
                intent=intent_str,
                state=state_str,
                iteration=1,
                escalated_to_user=False,
                simulated=simulated_flag,
                created_at=updated_dt,
                updated_at=updated_dt,
            )
            sess.add(inv_row)

            if obs is not None:
                for ev in obs.evidence:
                    if sess.get(EvidenceRecordRow, ev.id) is not None:
                        continue
                    data_dict = (
                        ev.metrics.model_dump(exclude_none=True) if ev.metrics is not None else None
                    )
                    sess.add(
                        EvidenceRecordRow(
                            id=ev.id,
                            investigation_id=inv_id,
                            tool=ev.tool.value,
                            status=ev.status,
                            data_json=data_dict,
                            simulated=ev.simulated,
                            collected_at=ensure_utc(ev.timestamp),
                        )
                    )

            if dec is not None:
                sess.add(
                    DecisionRow(
                        investigation_id=inv_id,
                        incident_summary=redact_text(dec.summary, redact_network=False)[:512],
                        observed_symptoms_json=[],
                        confirmed_facts_json=[
                            redact_text(f.observation, redact_network=False) for f in dec.facts
                        ],
                        suspected_root_causes_json=[
                            {
                                "explanation": h.explanation,
                                "alternative": h.alternative,
                                "supporting_ids": [str(eid) for eid in h.supporting_ids],
                                "contradicting_ids": [],
                                "confidence": h.heuristic_confidence,
                                "confidence_type": "heuristic",
                                "action": h.action,
                            }
                            for h in dec.hypotheses
                        ],
                        alternative_explanations_json=[],
                        supporting_evidence_ids_json=[str(f.evidence_id) for f in dec.facts],
                        contradicting_evidence_json=[str(cid) for cid in dec.contradicting_ids],
                        confidence_estimate=max(
                            (h.heuristic_confidence for h in dec.hypotheses), default=0.0
                        ),
                        severity=dec.severity,
                        recommended_actions_json=[h.action for h in dec.hypotheses],
                        missing_information_json=list(dec.missing),
                        verification_status=dec.verification,
                        human_approval_required=False,
                        created_at=updated_dt,
                    )
                )

            if outcome_raw in {"resolved", "unresolved"}:
                sess.add(
                    ResolutionOutcomeRow(
                        investigation_id=inv_id,
                        resolved=(outcome_raw == "resolved"),
                        confirmed_root_cause=(
                            redact_text(dec.summary, redact_network=False)[:512]
                            if dec is not None
                            else None
                        ),
                        recorded_at=updated_dt,
                    )
                )
            if db.is_sqlite and dec is not None:
                is_verified = outcome_raw == "resolved" and dec.verification == (
                    "observations_verified"
                )
                title = redact_text(dec.summary, redact_network=False)[:200]
                fts_body = " ".join(
                    [
                        intent_str,
                        title,
                        *(redact_text(f.observation, redact_network=False) for f in dec.facts),
                    ]
                )
                sess.connection().exec_driver_sql(
                    "INSERT INTO memory_fts(category, item_id, title, content, verified) "
                    "VALUES(?, ?, ?, ?, ?)",
                    ("episodic", str(inv_id), title, fts_body, "1" if is_verified else "0"),
                )
            imported += 1

        for upd_id_raw, upd_inv_raw, payload_raw in update_rows:
            upd_id = UUID(str(upd_id_raw))
            upd_inv_id = UUID(str(upd_inv_raw))
            if sess.get(InvestigationRow, upd_inv_id) is None:
                continue
            if sess.get(AgentMessageRow, upd_id) is not None:
                continue
            upd = Update.model_validate_json(str(payload_raw))
            sess.add(
                AgentMessageRow(
                    id=upd.id,
                    investigation_id=upd_inv_id,
                    correlation_id=upd_inv_id,
                    sender="supervisor",
                    recipient="reporter",
                    message_type="task_result",
                    payload_json={"legacy_stage": upd.stage.value},
                    evidence_ids_json=[],
                    status="ok",
                    created_at=ensure_utc(upd.timestamp),
                )
            )

    return imported


def ensure_datetime(raw: str) -> datetime:
    return datetime.fromisoformat(raw)
