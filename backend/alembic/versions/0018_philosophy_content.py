"""Add philosophy page content config keys

Revision ID: 0018_philosophy_content
Revises: 0017_user_sessions
Create Date: 2026-05-22
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0018_philosophy_content"
down_revision: Union[str, None] = "0017_user_sessions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    config_table = sa.table(
        "system_config",
        sa.column("key", sa.String),
        sa.column("value", postgresql.JSONB),
        sa.column("value_type", sa.String),
        sa.column("category", sa.String),
        sa.column("label", sa.String),
        sa.column("description", sa.Text),
        sa.column("is_secret", sa.Boolean),
    )
    op.bulk_insert(config_table, [
        {
            "key": "philosophy.title",
            "value": "Our Philosophy",
            "value_type": "string",
            "category": "philosophy",
            "label": "Page Title",
            "description": "Heading displayed at the top of the Philosophy page.",
            "is_secret": False,
        },
        {
            "key": "philosophy.content",
            "value": "",
            "value_type": "text",
            "category": "philosophy",
            "label": "Page Content",
            "description": "Body text for the Philosophy page. Separate paragraphs with blank lines.",
            "is_secret": False,
        },
    ])


def downgrade() -> None:
    op.execute("DELETE FROM system_config WHERE key IN ('philosophy.title', 'philosophy.content')")
