"""Add job_runs.parent_run_id: group manual_scan's sub-jobs under one parent.

Revision ID: 0033_job_runs_parent_run_id
Revises: 0032_ghsa_max_pub_mod_gap
"""
from alembic import op

revision = "0033_job_runs_parent_run_id"
down_revision = "0032_ghsa_max_pub_mod_gap"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE job_runs
        ADD COLUMN IF NOT EXISTS parent_run_id BIGINT REFERENCES job_runs(id) ON DELETE SET NULL
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_job_runs_parent_run_id ON job_runs (parent_run_id)")


def downgrade():
    op.execute("DROP INDEX IF EXISTS ix_job_runs_parent_run_id")
    op.execute("ALTER TABLE job_runs DROP COLUMN IF EXISTS parent_run_id")
