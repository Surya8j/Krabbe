"""scan_notifications escalation counters

Revision ID: 0022_notif_escalation_cols
Revises: 0021_cve_escalation_ts
Branch labels: None
Depends on: None

Adds two counter columns to scan_notifications:
- escalated_vulnerabilities: matched CVEs whose severity changed during the scan window
- new_kev_matches: matched CVEs that newly appeared in the CISA KEV list
"""
import sqlalchemy as sa
from alembic import op

revision = "0022_notif_escalation_cols"
down_revision = "0021_cve_escalation_ts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_notifications",
        sa.Column("escalated_vulnerabilities", sa.Integer,
                  nullable=False, server_default="0"))
    op.add_column("scan_notifications",
        sa.Column("new_kev_matches", sa.Integer,
                  nullable=False, server_default="0"))


def downgrade() -> None:
    op.drop_column("scan_notifications", "escalated_vulnerabilities")
    op.drop_column("scan_notifications", "new_kev_matches")
