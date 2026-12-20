"""Create the 18 core NETRA tables, memory auxiliary tables, and SQLite FTS5 index.

Revision ID: 0001_phase6_initial
Revises:
Create Date: 2026-12-20 00:30:00+00:00
"""

from collections.abc import Sequence

from alembic import op

from netra.database.models import Base, MemoryBase

revision: str = "0001_phase6_initial"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    MemoryBase.metadata.create_all(bind=bind)
    if bind.dialect.name == "sqlite":
        op.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts "
            "USING fts5(category UNINDEXED, item_id UNINDEXED, title, content, verified UNINDEXED)"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        op.execute("DROP TABLE IF EXISTS memory_fts")
    MemoryBase.metadata.drop_all(bind=bind)
    Base.metadata.drop_all(bind=bind)
