"""Split retention CVE setting into unmatched_cve_days and old_cve_days.

Revision ID: 0014_retention_split_settings
Revises: 0013_news_window_setting
"""
from alembic import op

revision = "0014_retention_split_settings"
down_revision = "0013_news_window_setting"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES
          ('retention.unmatched_cve_days', '0', 'retention', 'int',
           'Unmatched CVE retention (days)',
           'Delete CVEs with no asset matches older than N days. 0 = disabled.',
           false),
          ('retention.old_cve_days', '0', 'retention', 'int',
           'All CVE retention (days)',
           'Delete any CVE older than N days regardless of asset matches. 0 = disabled. Use with caution.',
           false)
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("""
        DELETE FROM system_config
        WHERE key IN ('retention.unmatched_cve_days', 'retention.old_cve_days')
    """)
