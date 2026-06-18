"""watchlist fetch tracking columns

Revision ID: 0007_watchlist_fetch_tracking
Revises: 0006_user_watchlist
Create Date: 2026-05-07
"""
import sqlalchemy as sa
from alembic import op

revision = "0007_watchlist_fetch_tracking"
down_revision = "0006_user_watchlist"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("user_watchlist_keywords",
        sa.Column("last_fetched_at", sa.TIMESTAMP(timezone=False), nullable=True))
    op.add_column("user_watchlist_keywords",
        sa.Column("fetched_count", sa.Integer, nullable=False, server_default=sa.text("0")))


def downgrade() -> None:
    op.drop_column("user_watchlist_keywords", "fetched_count")
    op.drop_column("user_watchlist_keywords", "last_fetched_at")
