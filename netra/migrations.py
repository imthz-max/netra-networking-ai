"""Versioned SQLite history schema. The caller owns commit and rollback."""

import sqlite3

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import Column, Connection, ForeignKey, Text


def _initial(op: Operations) -> None:
    op.create_table(
        "investigations",
        Column("id", Text, primary_key=True),
        Column("updated", Text, nullable=False),
        Column("stage", Text, nullable=False),
        Column("outcome", Text, nullable=True),
    )
    op.create_index("ix_investigations_updated", "investigations", ["updated"])
    op.create_table(
        "updates",
        Column("id", Text, primary_key=True),
        Column("investigation_id", Text, ForeignKey("investigations.id"), nullable=False),
        Column("payload", Text, nullable=False),
    )
    op.create_index("ix_updates_investigation", "updates", ["investigation_id"])
    for table in ("observations", "decisions"):
        op.create_table(
            table,
            Column("investigation_id", Text, ForeignKey("investigations.id"), primary_key=True),
            Column("payload", Text, nullable=False),
        )
    op.execute("CREATE VIRTUAL TABLE history USING fts5(investigation_id UNINDEXED, content)")


def migrate(connection: Connection) -> None:
    """Run inside engine.begin(). Reject unsupported versions without changing data."""
    driver = connection.connection.driver_connection
    if not isinstance(driver, sqlite3.Connection):
        raise ValueError("History requires SQLite")
    connection.exec_driver_sql("PRAGMA foreign_keys = ON")
    if not driver.in_transaction:
        # Legacy sqlite3 defers BEGIN until DML. Protect DDL and the version together.
        connection.exec_driver_sql("BEGIN IMMEDIATE")
    version = connection.exec_driver_sql("PRAGMA user_version").scalar_one()
    if version == 2:
        return
    if version not in (0, 1):
        raise RuntimeError("Unsupported history schema version")
    if version == 0:
        _initial(Operations(MigrationContext.configure(connection)))
    else:
        # Version 1 indexed prose only. Include successful probe names for
        # generic overview reports without changing evidence or interpretations.
        connection.exec_driver_sql(
            """UPDATE history SET content = content || ' ' || COALESCE((
                   SELECT group_concat(json_extract(e.value, '$.tool'), ' ')
                   FROM observations o, json_each(o.payload, '$.evidence') e
                   WHERE o.investigation_id = history.investigation_id
                     AND json_extract(e.value, '$.status') = 'ok'
                     AND json_extract(e.value, '$.tool') IN ('dns','tcp','interfaces','route')
               ), '')"""
        )
    connection.exec_driver_sql("PRAGMA user_version = 2")
