"""user watchlist keywords

Revision ID: 0006_user_watchlist
Revises: 0005_secondary_cpes
Create Date: 2026-05-07
"""
import sqlalchemy as sa
from alembic import op

revision = "0006_user_watchlist"
down_revision = "0005_secondary_cpes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_watchlist_keywords",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("keyword", sa.String(200), nullable=False),
        sa.Column(
            "created_at",
            sa.TIMESTAMP(timezone=False),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.UniqueConstraint("user_id", "keyword", name="uq_watchlist_user_keyword"),
    )
    op.create_index("ix_watchlist_user_id", "user_watchlist_keywords", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_watchlist_user_id", table_name="user_watchlist_keywords")
    op.drop_table("user_watchlist_keywords")
