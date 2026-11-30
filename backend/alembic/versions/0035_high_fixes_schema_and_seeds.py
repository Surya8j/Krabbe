"""Add assets.nvd_bootstrapped_at, job_runs.updated_at, missing schedule_config seeds,
Windows 11 / Server version_translations, and clear default api.external_key.

Revision ID: 0035_high_fixes_schema_and_seeds
Revises: 0034_widen_cvss_vector
"""
import sqlalchemy as sa
from alembic import op


revision = "0035_high_fixes_schema_and_seeds"
down_revision = "0034_widen_cvss_vector"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "assets",
        sa.Column("nvd_bootstrapped_at", sa.TIMESTAMP(timezone=False), nullable=True),
    )
    # Only mark assets that already have matched CVEs as bootstrapped; assets with
    # zero matches (e.g. created via CPE typeahead or CSV import) remain NULL so the
    # next scan fetches their historical CVEs from NVD once.
    op.execute(
        """
        UPDATE assets
        SET nvd_bootstrapped_at = CURRENT_TIMESTAMP
        WHERE EXISTS (
            SELECT 1 FROM asset_cve_matches m WHERE m.asset_id = assets.id
        )
        """
    )

    op.add_column(
        "job_runs",
        sa.Column("updated_at", sa.TIMESTAMP(timezone=False), nullable=True),
    )
    op.execute(
        "UPDATE job_runs SET updated_at = COALESCE(completed_at, started_at) WHERE updated_at IS NULL"
    )

    # Seed missing schedule_config rows so all 8 worker jobs appear in /admin/schedule
    op.execute(
        """
        INSERT INTO schedule_config (job_name, enabled, schedule_type, daily_time, interval_minutes, timezone)
        VALUES
            ('watchlist_fetch', true, 'daily', '02:10:00', NULL, 'Asia/Kolkata'),
            ('kev_refresh',     true, 'daily', '02:15:00', NULL, 'Asia/Kolkata'),
            ('epss_refresh',    true, 'daily', '02:20:00', NULL, 'Asia/Kolkata'),
            ('ghsa_fetch',      true, 'daily', '02:25:00', NULL, 'Asia/Kolkata')
        ON CONFLICT (job_name) DO NOTHING
        """
    )

    # Seed missing Windows 11 & Windows Server version translations
    op.execute(
        """
        INSERT INTO version_translations (vendor, product, friendly_version, nvd_version, notes)
        VALUES
            ('microsoft', 'windows_11',     '21H2', '10.0.22000', 'NT build for Windows 11 21H2'),
            ('microsoft', 'windows_11',     '22H2', '10.0.22621', 'NT build for Windows 11 22H2'),
            ('microsoft', 'windows_11',     '23H2', '10.0.22631', 'NT build for Windows 11 23H2'),
            ('microsoft', 'windows_11',     '24H2', '10.0.26100', 'NT build for Windows 11 24H2'),
            ('microsoft', 'windows_server', '2016', '10.0.14393', 'NT build for Server 2016 RTM'),
            ('microsoft', 'windows_server', '2025', '10.0.26100', 'NT build for Server 2025 RTM')
        ON CONFLICT (vendor, product, friendly_version)
        DO UPDATE SET nvd_version = EXCLUDED.nvd_version
        """
    )

    # Remove insecure hardcoded default api.external_key if persisted in system_config
    op.execute(
        """
        DELETE FROM system_config
        WHERE key = 'api.external_key'
          AND value = '"cve-ext-key-change-me"'::jsonb
        """
    )


def downgrade():
    op.execute(
        "DELETE FROM schedule_config WHERE job_name IN ('watchlist_fetch', 'kev_refresh', 'epss_refresh', 'ghsa_fetch')"
    )
    op.drop_column("job_runs", "updated_at")
    op.drop_column("assets", "nvd_bootstrapped_at")
