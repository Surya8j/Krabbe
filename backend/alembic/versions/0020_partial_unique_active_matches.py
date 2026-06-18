"""partial unique index for active asset-cve matches

Revision ID: 0020_match_partial_idx
Revises: 0019_perf_indexes_v2
Branch labels: None
Depends on: None

PostgreSQL treats NULL != NULL in standard unique constraints, so the
existing UniqueConstraint("asset_id","cve_id","asset_version_history_id")
allows multiple rows with history_id=NULL for the same (asset_id, cve_id).
This partial index closes that gap for the "active" (non-history) rows.
"""
from alembic import op

revision = "0020_match_partial_idx"
down_revision = "0019_perf_indexes_v2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uix_asset_cve_active "
        "ON asset_cve_matches (asset_id, cve_id) "
        "WHERE asset_version_history_id IS NULL"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uix_asset_cve_active")
