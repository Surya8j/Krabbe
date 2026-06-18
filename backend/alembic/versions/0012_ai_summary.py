"""Add AI summary to cve_cache and Groq config entries

Revision ID: 0012_ai_summary
Revises: 0011_epss_scores
Create Date: 2026-05-11
"""
import sqlalchemy as sa
from alembic import op

revision = "0012_ai_summary"
down_revision = "0011_epss_scores"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cve_cache", sa.Column("ai_summary", sa.Text(), nullable=True))

    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES
          ('groq.api_key',  '""',        'ai', 'secret', 'Groq API key',    'API key from console.groq.com (free)', true),
          ('groq.model',    '"llama-3.3-70b-versatile"', 'ai', 'string', 'Groq model', 'Model used for CVE analysis', false),
          ('groq.enabled',  'true',      'ai', 'bool',   'AI analysis enabled', 'Show AI analysis button in CVE modal', false)
        ON CONFLICT (key) DO NOTHING;
    """)


def downgrade() -> None:
    op.drop_column("cve_cache", "ai_summary")
    op.execute("DELETE FROM system_config WHERE key IN ('groq.api_key', 'groq.model', 'groq.enabled');")
