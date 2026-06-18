"""add performance indexes

Revision ID: 0004_perf_indexes
Revises: 0003_add_asset_tags
Create Date: 2026-05-07
"""
from alembic import op

revision = "0004_perf_indexes"
down_revision = "0003_add_asset_tags"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Compound index for the most common matches query: asset detail page + status filter
    op.create_index(
        "ix_acm_asset_status",
        "asset_cve_matches", ["asset_id", "status"],
        if_not_exists=True,
    )
    # Dashboard stats query: KEV + severity breakdown
    op.create_index(
        "ix_cve_cache_kev_severity",
        "cve_cache", ["is_kev", "severity"],
        if_not_exists=True,
    )
    # Asset hostname typeahead search (ilike queries)
    op.create_index(
        "ix_assets_hostname",
        "assets", ["hostname"],
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_index("ix_acm_asset_status", table_name="asset_cve_matches")
    op.drop_index("ix_cve_cache_kev_severity", table_name="cve_cache")
    op.drop_index("ix_assets_hostname", table_name="assets")
