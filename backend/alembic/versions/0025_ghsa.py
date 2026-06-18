"""GitHub Advisory Database (GHSA) tables and seed config

Revision ID: 0025_ghsa
Revises: 0024_cve_change_log
Create Date: 2026-06-09
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0025_ghsa"
down_revision = "0024_cve_change_log"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ghsa_cache",
        sa.Column("ghsa_id", sa.String(30), primary_key=True),
        sa.Column("cve_id", sa.String(20), nullable=True),
        sa.Column("summary", sa.Text, nullable=True),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("severity", sa.String(10), nullable=True),
        sa.Column("cvss_score", sa.Numeric(4, 1), nullable=True),
        sa.Column("cvss_vector", sa.String(100), nullable=True),
        sa.Column("published_at", sa.TIMESTAMP(timezone=False), nullable=True),
        sa.Column("updated_at", sa.TIMESTAMP(timezone=False), nullable=True),
        sa.Column("html_url", sa.String(200), nullable=True),
        sa.Column("references", postgresql.JSONB, nullable=True),
        sa.Column(
            "fetched_at",
            sa.TIMESTAMP(timezone=False),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    op.create_index("ix_ghsa_cache_severity", "ghsa_cache", ["severity"])
    op.create_index("ix_ghsa_cache_published_at", "ghsa_cache", ["published_at"])
    op.create_index("ix_ghsa_cache_updated_at", "ghsa_cache", ["updated_at"])
    op.create_index("ix_ghsa_cache_cve_id", "ghsa_cache", ["cve_id"])

    op.create_table(
        "ghsa_affected",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column(
            "ghsa_id",
            sa.String(30),
            sa.ForeignKey("ghsa_cache.ghsa_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ecosystem", sa.String(20), nullable=False),
        sa.Column("package_name", sa.String(200), nullable=False),
        sa.Column("vulnerable_version_range", sa.String(200), nullable=True),
        sa.Column("first_patched_version", sa.String(100), nullable=True),
    )
    op.create_index("ix_ghsa_affected_ghsa_id", "ghsa_affected", ["ghsa_id"])
    op.create_index("ix_ghsa_affected_eco_pkg", "ghsa_affected", ["ecosystem", "package_name"])

    config_table = sa.table(
        "system_config",
        sa.column("key", sa.String),
        sa.column("value", postgresql.JSONB),
        sa.column("value_type", sa.String),
        sa.column("category", sa.String),
        sa.column("label", sa.String),
        sa.column("description", sa.String),
        sa.column("is_secret", sa.Boolean),
    )

    def _cfg(key, value, value_type, category, label, description="", is_secret=False):
        return {
            "key": key, "value": value, "value_type": value_type,
            "category": category, "label": label,
            "description": description, "is_secret": is_secret,
        }

    op.bulk_insert(config_table, [
        _cfg(
            "github.api_token", "", "secret", "github",
            "GitHub Personal Access Token",
            "Optional. Raises rate limit from 60 to 5000 req/hour. No scopes needed for public advisories.",
            is_secret=True,
        ),
        _cfg(
            "github.api_url",
            "https://api.github.com/advisories",
            "string", "github", "GitHub Advisory API URL",
        ),
        _cfg(
            "github.fetch_window_days", 30, "int", "github",
            "Fetch window (days)",
            "How many days back to look when fetching advisories.",
        ),
    ])

    sched_table = sa.table(
        "schedule_config",
        sa.column("job_name", sa.String),
        sa.column("enabled", sa.Boolean),
        sa.column("schedule_type", sa.String),
        sa.column("daily_time", sa.Time),
        sa.column("interval_minutes", sa.Integer),
        sa.column("timezone", sa.String),
    )
    op.bulk_insert(sched_table, [{
        "job_name": "ghsa_fetch",
        "enabled": True,
        "schedule_type": "daily",
        "daily_time": "03:30:00",
        "interval_minutes": None,
        "timezone": "Asia/Kolkata",
    }])


def downgrade() -> None:
    op.execute("DELETE FROM schedule_config WHERE job_name = 'ghsa_fetch'")
    op.execute("DELETE FROM system_config WHERE key LIKE 'github.%'")
    op.drop_index("ix_ghsa_affected_eco_pkg", table_name="ghsa_affected")
    op.drop_index("ix_ghsa_affected_ghsa_id", table_name="ghsa_affected")
    op.drop_table("ghsa_affected")
    op.drop_index("ix_ghsa_cache_cve_id", table_name="ghsa_cache")
    op.drop_index("ix_ghsa_cache_updated_at", table_name="ghsa_cache")
    op.drop_index("ix_ghsa_cache_published_at", table_name="ghsa_cache")
    op.drop_index("ix_ghsa_cache_severity", table_name="ghsa_cache")
    op.drop_table("ghsa_cache")
