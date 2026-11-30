"""Widen CVSS vector columns to VARCHAR(255) for CVSS v4.0 vectors.

Revision ID: 0034_widen_cvss_vector
Revises: 0033_job_runs_parent_run_id
"""
import sqlalchemy as sa
from alembic import op


revision = "0034_widen_cvss_vector"
down_revision = "0033_job_runs_parent_run_id"
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column(
        "cve_cache",
        "cvss_v3_vector",
        existing_type=sa.String(100),
        type_=sa.String(255),
        existing_nullable=True,
    )
    op.alter_column(
        "ghsa_cache",
        "cvss_vector",
        existing_type=sa.String(100),
        type_=sa.String(255),
        existing_nullable=True,
    )


def downgrade():
    op.alter_column(
        "ghsa_cache",
        "cvss_vector",
        existing_type=sa.String(255),
        type_=sa.String(100),
        existing_nullable=True,
    )
    op.alter_column(
        "cve_cache",
        "cvss_v3_vector",
        existing_type=sa.String(255),
        type_=sa.String(100),
        existing_nullable=True,
    )
