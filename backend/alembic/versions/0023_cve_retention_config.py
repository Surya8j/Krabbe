"""Add nvd.cve_retention_days system config key

Revision ID: 0023_cve_retention_config
Revises: 0022_notif_escalation_cols
Branch labels: None
Depends on: None
"""
import sqlalchemy as sa
from alembic import op

revision = "0023_cve_retention_config"
down_revision = "0022_notif_escalation_cols"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(sa.text("""
        INSERT INTO system_config (key, value, value_type, category, label, description)
        VALUES (
            'nvd.cve_retention_days', '90', 'int', 'nvd',
            'CVE cache retention (days)',
            'Unmatched, non-KEV CVEs last modified more than this many days ago are pruned from the cache on each scan.'
        )
        ON CONFLICT (key) DO NOTHING
    """))


def downgrade() -> None:
    op.execute(sa.text("DELETE FROM system_config WHERE key = 'nvd.cve_retention_days'"))
