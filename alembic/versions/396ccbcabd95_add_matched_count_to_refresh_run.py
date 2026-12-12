"""add matched_count to refresh_run

Revision ID: 396ccbcabd95
Revises: 8b091b837d69
Create Date: 2026-12-12 16:16:28.296947

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '396ccbcabd95'
down_revision: Union[str, None] = '8b091b837d69'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # server_default backfills existing rows so the NOT NULL constraint holds.
    op.add_column(
        "refresh_run",
        sa.Column("matched_count", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("refresh_run", "matched_count")
