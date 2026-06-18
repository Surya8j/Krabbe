"""Add new_advisories column to scan_notifications.

Revision ID: 0026_notif_ghsa
Revises: 0025_ghsa
"""
from alembic import op
import sqlalchemy as sa

revision = "0026_notif_ghsa"
down_revision = "0025_ghsa"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_notifications",
        sa.Column("new_advisories", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("scan_notifications", "new_advisories")
