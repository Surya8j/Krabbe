"""Add nvd.max_pub_mod_gap_days: skip old-CVE re-modifications during cve_fetch.

Revision ID: 0031_nvd_max_pub_mod_gap
Revises: 0030_ui_new_match_window
"""
from alembic import op


revision = "0031_nvd_max_pub_mod_gap"
down_revision = "0030_ui_new_match_window"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'nvd.max_pub_mod_gap_days', '180', 'nvd', 'int',
            'Max publication → modification gap (days)',
            'During cve_fetch, skip modifications whose gap between the CVE''s original publication and this modification exceeds N days. Filters NVD bulk re-enrichment of very old CVEs while still capturing legitimate late CVSS/CPE updates within the window. KEV/EPSS updates come from separate refresh jobs and are unaffected. 0 disables the filter.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("DELETE FROM system_config WHERE key = 'nvd.max_pub_mod_gap_days'")
