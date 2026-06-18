"""Add EPSS score columns to cve_cache

Revision ID: 0011_epss_scores
Revises: 0010_first_cached_at
Create Date: 2026-05-11
"""
import sqlalchemy as sa
from alembic import op

revision = "0011_epss_scores"
down_revision = "0010_first_cached_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cve_cache", sa.Column("epss_score", sa.Numeric(6, 4), nullable=True))
    op.add_column("cve_cache", sa.Column("epss_percentile", sa.Numeric(6, 4), nullable=True))
    op.add_column("cve_cache", sa.Column("epss_date", sa.Date(), nullable=True))


def downgrade() -> None:
    op.drop_column("cve_cache", "epss_date")
    op.drop_column("cve_cache", "epss_percentile")
    op.drop_column("cve_cache", "epss_score")
