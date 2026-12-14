"""Remember the trained-model thresholds in effect before each activation, for rollback

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-14 08:30:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('model_versions') as batch:
        batch.add_column(sa.Column('previous_model_thresholds', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('model_versions') as batch:
        batch.drop_column('previous_model_thresholds')
