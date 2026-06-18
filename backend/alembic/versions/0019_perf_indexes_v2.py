"""additional performance indexes

Revision ID: 0019_perf_indexes_v2
Revises: 0018_philosophy_content
Create Date: 2026-05-23
"""
from alembic import op

revision = "0019_perf_indexes_v2"
down_revision = "0018_philosophy_content"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # asset_cve_matches.cve_id — join target in match list + dashboard severity breakdown
    op.create_index("ix_acm_cve_id", "asset_cve_matches", ["cve_id"], if_not_exists=True)

    # asset_cve_matches.detected_at — dashboard vulnerability timeline date filter
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_acm_detected_at "
        "ON asset_cve_matches (detected_at DESC)"
    )

    # asset_cve_matches (status, cve_id) — dashboard severity count grouped by status
    op.create_index(
        "ix_acm_status_cve_id", "asset_cve_matches", ["status", "cve_id"], if_not_exists=True
    )

    # GIN trigram on assets.vendor, assets.product, assets.cpe_string
    # pg_trgm already enabled in migration 0008_news_search_indexes
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_assets_vendor_trgm "
        "ON assets USING GIN (vendor gin_trgm_ops)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_assets_product_trgm "
        "ON assets USING GIN (product gin_trgm_ops)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_assets_cpe_string_trgm "
        "ON assets USING GIN (cpe_string gin_trgm_ops)"
    )


def downgrade() -> None:
    op.drop_index("ix_acm_cve_id", table_name="asset_cve_matches")
    op.drop_index("ix_acm_detected_at", table_name="asset_cve_matches")
    op.drop_index("ix_acm_status_cve_id", table_name="asset_cve_matches")
    op.execute("DROP INDEX IF EXISTS idx_assets_vendor_trgm")
    op.execute("DROP INDEX IF EXISTS idx_assets_product_trgm")
    op.execute("DROP INDEX IF EXISTS idx_assets_cpe_string_trgm")
