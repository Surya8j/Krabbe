"""Add display.default_news_window_days config setting

Revision ID: 0013_news_window_setting
Revises: 0012_ai_summary
Create Date: 2026-05-13
"""
from alembic import op

revision = "0013_news_window_setting"
down_revision = "0012_ai_summary"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
          'display.default_news_window_days', '90', 'display', 'int',
          'CVE Intel default window (days)',
          'Number of days back the CVE Intel feed shows by default (e.g. 30, 90, 180)',
          false
        )
        ON CONFLICT (key) DO NOTHING;
    """)


def downgrade() -> None:
    op.execute("DELETE FROM system_config WHERE key = 'display.default_news_window_days';")
