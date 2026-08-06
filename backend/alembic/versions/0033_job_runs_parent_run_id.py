"""Add job_runs.parent_run_id: group manual_scan's sub-jobs under one parent.

manual_scan runs 6 other @tracked_job-wrapped functions internally
(cve_fetch, kev_refresh, epss_refresh, watchlist_fetch, ghsa_fetch,
match_scan), so a single "Scan Now" click has always produced ~7 job_runs
rows with no way to tell they belong together. jobs/tracked.py now threads
the currently-running job's id through a contextvar so nested tracked_job
calls can record it here.

Revision ID: 0033_job_runs_parent_run_id
Revises: 0032_ghsa_max_pub_mod_gap
"""
import sqlalchemy as sa
from alembic import op

revision = "0033_job_runs_parent_run_id"
down_revision = "0032_ghsa_max_pub_mod_gap"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "job_runs",
        sa.Column(
            "parent_run_id",
            sa.BigInteger(),
            sa.ForeignKey("job_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_job_runs_parent_run_id", "job_runs", ["parent_run_id"])


def downgrade():
    op.drop_index("ix_job_runs_parent_run_id", "job_runs")
    op.drop_column("job_runs", "parent_run_id")
