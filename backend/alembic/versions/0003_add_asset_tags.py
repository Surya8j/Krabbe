"""add asset tags

Revision ID: 0003_add_asset_tags
Revises: 0002_seed_defaults
Create Date: 2026-05-07
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_add_asset_tags"
down_revision: Union[str, None] = "0002_seed_defaults"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.add_column(
        "assets",
        sa.Column("tags", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb"), nullable=False),
    )

def downgrade() -> None:
    op.drop_column("assets", "tags")
