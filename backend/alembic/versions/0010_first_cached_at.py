"""Add first_cached_at to cve_cache

Revision ID: 0010_first_cached_at
Revises: 0009_watchlist_ignore
Create Date: 2026-05-08
"""
import sqlalchemy as sa
from alembic import op

revision = "0010_first_cached_at"
down_revision = "0009_watchlist_ignore"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cve_cache",
        sa.Column(
            "first_cached_at",
            sa.TIMESTAMP(),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )


def downgrade() -> None:
    op.drop_column("cve_cache", "first_cached_at")
