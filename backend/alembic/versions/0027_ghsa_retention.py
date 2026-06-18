"""Add retention.ghsa_days config for GHSA advisory cleanup.

Revision ID: 0027_ghsa_retention
Revises: 0026_notif_ghsa
"""
from alembic import op

revision = "0027_ghsa_retention"
down_revision = "0026_notif_ghsa"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'retention.ghsa_days', '180', 'retention', 'int',
            'GitHub Advisory retention (days)',
            'Delete GHSA advisories older than N days that do not match any watchlist keyword. 0 = disabled.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("DELETE FROM system_config WHERE key = 'retention.ghsa_days'")
