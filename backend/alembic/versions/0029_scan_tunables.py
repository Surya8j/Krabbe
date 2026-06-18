"""Add scan.* tunables for the match engine.

Revision ID: 0029_scan_tunables
Revises: 0028_scheduler_config
"""
from alembic import op


revision = "0029_scan_tunables"
down_revision = "0028_scheduler_config"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'scan.match_max_workers', '0', 'scan', 'int',
            'Match scan worker processes',
            'Number of worker processes used to evaluate asset/CVE matches in parallel. 0 = auto (CPU cores, capped at 8). Parallelism only engages once the number of distinct asset signatures reaches the threshold below.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)
    op.execute("""
        INSERT INTO system_config (key, value, category, value_type, label, description, is_secret)
        VALUES (
            'scan.parallel_min_keys', '200', 'scan', 'int',
            'Min distinct assets for parallel scan',
            'A match scan only spins up the process pool when it has at least this many *distinct* asset signatures to evaluate. Below it, evaluation runs in-process to avoid process-spawn overhead. Identical hosts collapse to one signature, so this counts unique software profiles, not raw host count.',
            false
        )
        ON CONFLICT (key) DO NOTHING
    """)


def downgrade():
    op.execute("DELETE FROM system_config WHERE key IN ("
               "'scan.match_max_workers', "
               "'scan.parallel_min_keys')")
