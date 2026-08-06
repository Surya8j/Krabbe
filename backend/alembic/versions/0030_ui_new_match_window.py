"""Add ui.* tunables for the "new match" cutoff and post-scan notification recency.

Revision ID: 0030_ui_new_match_window
Revises: 0029_scan_tunables
"""
from alembic import op


revision = "0030_ui_new_match_window"
down_revision = "0029_scan_tunables"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'ui.new_match_window_hours', '168', 'ui', 'int',
            'New match window (hours)',
            'Detections within the last N hours are considered "new" on the Vulnerabilities page (default filter) and the "New this week" dashboard tile. Also drives the NEW badge next to fresh CVE rows. 168 = 7 days.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'ui.escalation_recency_days', '30', 'ui', 'int',
            'Post-scan notification recency (days)',
            'Post-scan "escalated" and "new KEV" counters only include CVEs published within the last N days. Prevents NVD bulk re-enrichment of old (2020, 2023) CVEs from bloating notification counts. Only affects the badge count, not the underlying data.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("DELETE FROM system_config WHERE key IN ("
               "'ui.new_match_window_hours', "
               "'ui.escalation_recency_days')")
