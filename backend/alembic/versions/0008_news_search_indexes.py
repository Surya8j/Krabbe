"""fast search indexes for CVE intel feed

Revision ID: 0008_news_search_indexes
Revises: 0007_watchlist_fetch_tracking
Create Date: 2026-05-07
"""
from alembic import op
import sqlalchemy as sa

revision = "0008_news_search_indexes"
down_revision = "0007_watchlist_fetch_tracking"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Enable trigram extension (needed for fast ilike on text columns)
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    # GIN trigram index on description — makes ilike '%keyword%' fast
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_cve_description_trgm "
        "ON cve_cache USING GIN (description gin_trgm_ops)"
    )

    # GIN trigram index on cve_id — makes ilike '%CVE-2024%' fast
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_cve_id_trgm "
        "ON cve_cache USING GIN (cve_id gin_trgm_ops)"
    )

    # Partial index for the default feed sort: non-rejected rows by published_date desc
    op.create_index(
        "idx_cve_published_not_rejected",
        "cve_cache",
        [sa.text("published_date DESC NULLS LAST")],
        postgresql_where=sa.text("is_rejected = FALSE"),
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_index("idx_cve_published_not_rejected", table_name="cve_cache")
    op.execute("DROP INDEX IF EXISTS idx_cve_id_trgm")
    op.execute("DROP INDEX IF EXISTS idx_cve_description_trgm")
