"""cve severity and kev escalation timestamps

Revision ID: 0021_cve_escalation_ts
Revises: 0020_match_partial_idx
Branch labels: None
Depends on: None

Adds two nullable timestamp columns to cve_cache:
- severity_changed_at: set whenever a CVE's severity changes on re-fetch
- kev_changed_at: set the first time (and each time) a CVE newly enters the KEV list
"""
import sqlalchemy as sa
from alembic import op

revision = "0021_cve_escalation_ts"
down_revision = "0020_match_partial_idx"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cve_cache",
        sa.Column("severity_changed_at", sa.TIMESTAMP(timezone=False), nullable=True))
    op.add_column("cve_cache",
        sa.Column("kev_changed_at", sa.TIMESTAMP(timezone=False), nullable=True))


def downgrade() -> None:
    op.drop_column("cve_cache", "severity_changed_at")
    op.drop_column("cve_cache", "kev_changed_at")
