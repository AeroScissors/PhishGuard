"""Model artifact format, explanation method and recommended thresholds

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-13 22:00:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('model_versions') as batch:
        batch.add_column(sa.Column('artifact_format', sa.String(length=32), nullable=False, server_default='skops'))
        batch.add_column(sa.Column('explanation_method', sa.String(length=40), nullable=False, server_default=''))
        batch.add_column(sa.Column('recommended_thresholds', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('model_versions') as batch:
        batch.drop_column('recommended_thresholds')
        batch.drop_column('explanation_method')
        batch.drop_column('artifact_format')
