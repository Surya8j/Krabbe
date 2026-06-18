"""Add scheduler.* tunables for the worker.

Revision ID: 0028_scheduler_config
Revises: 0027_ghsa_retention
"""
from alembic import op

revision = "0028_scheduler_config"
down_revision = "0027_ghsa_retention"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'scheduler.stale_running_minutes', '180', 'scheduler', 'int',
            'Stale running job cutoff (minutes)',
            'A job_runs row stuck in status=running longer than this is marked failed by the worker''s periodic cleanup. Keep comfortably above the slowest legitimate job (CPE refresh, backfill).',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'scheduler.partial_failure_threshold', '2', 'scheduler', 'int',
            'Manual scan partial-failure threshold',
            'Number of warnings during a manual_scan run before the JobRun is marked status=partial instead of success. The 8-step pipeline can survive one or two sub-step failures, but more should be flagged.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("DELETE FROM system_config WHERE key IN ("
               "'scheduler.stale_running_minutes', "
               "'scheduler.partial_failure_threshold')")
