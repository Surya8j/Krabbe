"""scan_notifications table

Revision ID: 0015_scan_notifications
Revises: 0014_retention_split_settings
Create Date: 2026-05-14
"""
import sqlalchemy as sa
from alembic import op

revision = "0015_scan_notifications"
down_revision = "0014_retention_split_settings"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "scan_notifications",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("job_run_id", sa.Integer(),
                  sa.ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=True),
        sa.Column("job_name", sa.String(50), nullable=False),
        sa.Column("new_vulnerabilities", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("new_intel", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_scan_notifications_created_at", "scan_notifications", ["created_at"])


def downgrade():
    op.drop_index("ix_scan_notifications_created_at", "scan_notifications")
    op.drop_table("scan_notifications")
