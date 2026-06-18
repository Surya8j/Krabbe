"""initial schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-05-05
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(50), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("email", sa.String(100)),
        sa.Column("role", sa.String(20), nullable=False, server_default=sa.text("'analyst'")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("TRUE")),
        sa.Column(
            "must_change_password",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.Column(
            "failed_login_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("locked_until", sa.TIMESTAMP()),
        sa.Column("last_login_at", sa.TIMESTAMP()),
        sa.Column("password_changed_at", sa.TIMESTAMP()),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "assets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("vendor", sa.String(100), nullable=False),
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("version_friendly", sa.String(100), nullable=False),
        sa.Column("version_nvd", sa.String(100), nullable=False),
        sa.Column("version_type", sa.String(20), nullable=False),
        sa.Column("version_normalized", postgresql.JSONB()),
        sa.Column("hostname", sa.String(255)),
        sa.Column("ip_address", postgresql.INET()),
        sa.Column("asset_type_code", sa.String(50)),
        sa.Column("criticality_code", sa.String(50)),
        sa.Column("cpe_string", sa.String(500)),
        sa.Column("status", sa.String(20), nullable=False, server_default=sa.text("'active'")),
        sa.Column("notes", sa.Text()),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("vendor", "product", "hostname", name="uq_asset_vendor_product_hostname"),
    )
    op.create_index("idx_assets_vendor_product", "assets", ["vendor", "product"])
    op.create_index("idx_assets_status", "assets", ["status"])
    op.create_index("idx_assets_criticality", "assets", ["criticality_code"])

    op.create_table(
        "asset_version_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "asset_id",
            sa.Integer(),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version_friendly", sa.String(100), nullable=False),
        sa.Column("version_nvd", sa.String(100), nullable=False),
        sa.Column("version_type", sa.String(20), nullable=False),
        sa.Column("version_normalized", postgresql.JSONB()),
        sa.Column("cpe_string", sa.String(500)),
        sa.Column("start_date", sa.TIMESTAMP(), nullable=False),
        sa.Column("end_date", sa.TIMESTAMP()),
        sa.Column("change_reason", sa.Text()),
        sa.Column("changed_by", sa.String(50)),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("idx_version_history_asset", "asset_version_history", ["asset_id"])
    op.create_index(
        "idx_version_history_dates", "asset_version_history", ["start_date", "end_date"]
    )

    op.create_table(
        "cve_cache",
        sa.Column("cve_id", sa.String(20), primary_key=True),
        sa.Column("description", sa.Text()),
        sa.Column("published_date", sa.TIMESTAMP()),
        sa.Column("last_modified_date", sa.TIMESTAMP()),
        sa.Column("cvss_v3_score", sa.Numeric(3, 1)),
        sa.Column("cvss_v3_vector", sa.String(100)),
        sa.Column("severity", sa.String(20)),
        sa.Column("configurations", postgresql.JSONB()),
        sa.Column("refs", postgresql.JSONB()),
        sa.Column("cwe_ids", postgresql.JSONB()),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.text("FALSE")),
        sa.Column("is_rejected", sa.Boolean(), nullable=False, server_default=sa.text("FALSE")),
        sa.Column("fetched_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
        sa.Column("source", sa.String(20), nullable=False, server_default=sa.text("'NVD'")),
    )
    op.create_index("idx_cve_severity", "cve_cache", ["severity"])
    op.create_index("idx_cve_published", "cve_cache", ["published_date"])
    op.create_index("idx_cve_last_modified", "cve_cache", ["last_modified_date"])
    op.create_index("idx_cve_kev", "cve_cache", ["is_kev"], postgresql_where=sa.text("is_kev = TRUE"))

    op.create_table(
        "cve_affected_products",
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve_cache.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("vendor", sa.String(100), nullable=False),
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("cpe_prefix", sa.String(300), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", "cpe_prefix", name="pk_cve_affected_products"),
    )
    op.create_index("idx_affected_vendor_product", "cve_affected_products", ["vendor", "product"])

    op.create_table(
        "asset_cve_matches",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "asset_id",
            sa.Integer(),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_version_history_id",
            sa.Integer(),
            sa.ForeignKey("asset_version_history.id", ondelete="SET NULL"),
        ),
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve_cache.cve_id"),
            nullable=False,
        ),
        sa.Column("match_type", sa.String(50), nullable=False),
        sa.Column("match_confidence", sa.String(20), nullable=False),
        sa.Column("status", sa.String(30), nullable=False, server_default=sa.text("'open'")),
        sa.Column("detected_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
        sa.Column("mitigated_date", sa.TIMESTAMP()),
        sa.Column("mitigated_by", sa.String(50)),
        sa.Column("mitigation_method", sa.Text()),
        sa.Column("notes", sa.Text()),
        sa.Column("needs_review_reason", sa.Text()),
        sa.UniqueConstraint(
            "asset_id", "cve_id", "asset_version_history_id", name="uq_asset_cve_history"
        ),
    )
    op.create_index("idx_matches_asset", "asset_cve_matches", ["asset_id"])
    op.create_index("idx_matches_cve", "asset_cve_matches", ["cve_id"])
    op.create_index("idx_matches_status", "asset_cve_matches", ["status"])
    op.create_index("idx_matches_detected", "asset_cve_matches", ["detected_at"])

    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("actor_username", sa.String(50)),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(50)),
        sa.Column("resource_id", sa.String(100)),
        sa.Column("details", postgresql.JSONB()),
        sa.Column("ip_address", postgresql.INET()),
        sa.Column("user_agent", sa.Text()),
        sa.Column("created_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("idx_audit_user", "audit_log", ["user_id"])
    op.create_index("idx_audit_action", "audit_log", ["action"])
    op.create_index("idx_audit_resource", "audit_log", ["resource_type", "resource_id"])
    op.create_index(
        "idx_audit_created", "audit_log", [sa.text("created_at DESC")]
    )

    op.create_table(
        "system_config",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", postgresql.JSONB(), nullable=False),
        sa.Column("value_type", sa.String(20), nullable=False),
        sa.Column("category", sa.String(50), nullable=False),
        sa.Column("label", sa.String(200), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("is_secret", sa.Boolean(), nullable=False, server_default=sa.text("FALSE")),
        sa.Column("last_modified_by", sa.String(50)),
        sa.Column(
            "last_modified_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index("idx_config_category", "system_config", ["category"])

    op.create_table(
        "taxonomy_value",
        sa.Column("taxonomy", sa.String(50), nullable=False),
        sa.Column("code", sa.String(50), nullable=False),
        sa.Column("label", sa.String(200), nullable=False),
        sa.Column("color", sa.String(20)),
        sa.Column("sort_order", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("TRUE")),
        sa.PrimaryKeyConstraint("taxonomy", "code", name="pk_taxonomy_value"),
    )

    op.create_table(
        "schedule_config",
        sa.Column("job_name", sa.String(100), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("TRUE")),
        sa.Column("schedule_type", sa.String(20), nullable=False),
        sa.Column("daily_time", sa.Time()),
        sa.Column("interval_minutes", sa.Integer()),
        sa.Column(
            "timezone",
            sa.String(50),
            nullable=False,
            server_default=sa.text("'Asia/Kolkata'"),
        ),
        sa.Column("last_modified_by", sa.String(50)),
        sa.Column(
            "last_modified_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "(schedule_type = 'daily' AND daily_time IS NOT NULL AND interval_minutes IS NULL) "
            "OR (schedule_type = 'interval' AND interval_minutes IS NOT NULL AND daily_time IS NULL)",
            name="ck_schedule_config_type_fields",
        ),
    )

    op.create_table(
        "job_runs",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("job_name", sa.String(100), nullable=False),
        sa.Column("triggered_by", sa.String(50)),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("started_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()),
        sa.Column("completed_at", sa.TIMESTAMP()),
        sa.Column("items_processed", sa.Integer()),
        sa.Column("progress_message", sa.Text()),
        sa.Column("error_message", sa.Text()),
        sa.Column("details", postgresql.JSONB()),
    )
    op.create_index(
        "idx_job_runs_name_started",
        "job_runs",
        ["job_name", sa.text("started_at DESC")],
    )
    op.create_index("idx_job_runs_status", "job_runs", ["status"])

    op.create_table(
        "version_translations",
        sa.Column("vendor", sa.String(100), nullable=False),
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("friendly_version", sa.String(100), nullable=False),
        sa.Column("nvd_version", sa.String(100), nullable=False),
        sa.Column("notes", sa.Text()),
        sa.PrimaryKeyConstraint(
            "vendor", "product", "friendly_version", name="pk_version_translations"
        ),
    )

    op.create_table(
        "cpe_lookup",
        sa.Column("vendor", sa.String(100), nullable=False),
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("cpe_prefix", sa.String(300), nullable=False),
        sa.Column("titles", postgresql.JSONB()),
        sa.Column(
            "last_seen_at", sa.TIMESTAMP(), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("vendor", "product", name="pk_cpe_lookup"),
    )


def downgrade() -> None:
    op.drop_table("cpe_lookup")
    op.drop_table("version_translations")
    op.drop_index("idx_job_runs_status", table_name="job_runs")
    op.drop_index("idx_job_runs_name_started", table_name="job_runs")
    op.drop_table("job_runs")
    op.drop_table("schedule_config")
    op.drop_table("taxonomy_value")
    op.drop_index("idx_config_category", table_name="system_config")
    op.drop_table("system_config")
    op.drop_index("idx_audit_created", table_name="audit_log")
    op.drop_index("idx_audit_resource", table_name="audit_log")
    op.drop_index("idx_audit_action", table_name="audit_log")
    op.drop_index("idx_audit_user", table_name="audit_log")
    op.drop_table("audit_log")
    op.drop_index("idx_matches_detected", table_name="asset_cve_matches")
    op.drop_index("idx_matches_status", table_name="asset_cve_matches")
    op.drop_index("idx_matches_cve", table_name="asset_cve_matches")
    op.drop_index("idx_matches_asset", table_name="asset_cve_matches")
    op.drop_table("asset_cve_matches")
    op.drop_index("idx_affected_vendor_product", table_name="cve_affected_products")
    op.drop_table("cve_affected_products")
    op.drop_index("idx_cve_kev", table_name="cve_cache")
    op.drop_index("idx_cve_last_modified", table_name="cve_cache")
    op.drop_index("idx_cve_published", table_name="cve_cache")
    op.drop_index("idx_cve_severity", table_name="cve_cache")
    op.drop_table("cve_cache")
    op.drop_index("idx_version_history_dates", table_name="asset_version_history")
    op.drop_index("idx_version_history_asset", table_name="asset_version_history")
    op.drop_table("asset_version_history")
    op.drop_index("idx_assets_criticality", table_name="assets")
    op.drop_index("idx_assets_status", table_name="assets")
    op.drop_index("idx_assets_vendor_product", table_name="assets")
    op.drop_table("assets")
    op.drop_table("users")
