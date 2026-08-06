"""Add github.max_pub_mod_gap_days: skip old-advisory re-modifications during ghsa_fetch.

Revision ID: 0032_ghsa_max_pub_mod_gap
Revises: 0031_nvd_max_pub_mod_gap
"""
from alembic import op


revision = "0032_ghsa_max_pub_mod_gap"
down_revision = "0031_nvd_max_pub_mod_gap"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'github.max_pub_mod_gap_days', '180', 'github', 'int',
            'Max GHSA publication → modification gap (days)',
            'During ghsa_fetch, skip advisory modifications whose gap between the advisory''s original publication and this update exceeds N days. Filters GitHub bulk re-processing of very old advisories while still capturing legitimate late edits within the window. 0 disables the filter.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("DELETE FROM system_config WHERE key = 'github.max_pub_mod_gap_days'")
