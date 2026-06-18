"""Add notif_seen_at to users table

Revision ID: 0016_user_notif_seen_at
Revises: 0015_scan_notifications
Create Date: 2026-05-14
"""
import sqlalchemy as sa
from alembic import op

revision = "0016_user_notif_seen_at"
down_revision = "0015_scan_notifications"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("notif_seen_at", sa.DateTime(), nullable=True))


def downgrade():
    op.drop_column("users", "notif_seen_at")
