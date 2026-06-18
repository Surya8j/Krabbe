"""watchlist ignored CVEs table + watchlist_start_date config

Revision ID: 0009_watchlist_ignore
Revises: 0008_news_search_indexes
Create Date: 2026-05-08
"""
import sqlalchemy as sa
from alembic import op

revision = "0009_watchlist_ignore"
down_revision = "0008_news_search_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "watchlist_ignored_cves",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("cve_id", sa.String(20), nullable=False),
        sa.Column("ignored_at", sa.TIMESTAMP(), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "cve_id", name="uq_ignored_user_cve"),
    )

    # Seed watchlist_start_date config — defaults to same as historical_start_date
    op.execute("""
        INSERT INTO system_config (key, value, value_type, category, label, description)
        VALUES (
            'nvd.watchlist_start_date',
            '"2025-01-01"',
            'string',
            'nvd',
            'Watchlist fetch start date',
            'CVEs published before this date are excluded from watchlist keyword fetches. Changing this date and running a scan will remove older unmatched CVEs from cache.'
        )
        ON CONFLICT (key) DO NOTHING;
    """)


def downgrade() -> None:
    op.drop_table("watchlist_ignored_cves")
    op.execute("DELETE FROM system_config WHERE key = 'nvd.watchlist_start_date'")
