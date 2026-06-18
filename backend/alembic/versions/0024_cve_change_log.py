"""cve_change_log table and any_field_changed_at column

Revision ID: 0024_cve_change_log
Revises: 0023_cve_retention_config
Create Date: 2026-06-01
"""
import sqlalchemy as sa
from alembic import op

revision = "0024_cve_change_log"
down_revision = "0023_cve_retention_config"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "cve_cache",
        sa.Column("any_field_changed_at", sa.TIMESTAMP(timezone=False), nullable=True),
    )
    op.create_index(
        "ix_cve_cache_any_field_changed_at",
        "cve_cache",
        ["any_field_changed_at"],
    )
    op.create_table(
        "cve_change_log",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column(
            "cve_id",
            sa.Text,
            sa.ForeignKey("cve_cache.cve_id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "changed_at",
            sa.TIMESTAMP(timezone=False),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("field_name", sa.Text, nullable=False),
        sa.Column("old_value", sa.Text, nullable=True),
        sa.Column("new_value", sa.Text, nullable=True),
    )


def downgrade():
    op.drop_table("cve_change_log")
    op.drop_index("ix_cve_cache_any_field_changed_at", table_name="cve_cache")
    op.drop_column("cve_cache", "any_field_changed_at")
