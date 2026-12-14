"""Trained-model enforcement modes (monitoring, warnings only) and evaluation reports

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-14 08:00:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('verdicts') as batch:
        batch.add_column(sa.Column('enforcement_mode', sa.String(length=16), nullable=False, server_default=''))
        batch.add_column(sa.Column('action_capped', sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column('shadow', sa.JSON(), nullable=True))
    with op.batch_alter_table('model_versions') as batch:
        batch.add_column(sa.Column('evaluation_report', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('model_versions') as batch:
        batch.drop_column('evaluation_report')
    with op.batch_alter_table('verdicts') as batch:
        batch.drop_column('shadow')
        batch.drop_column('action_capped')
        batch.drop_column('enforcement_mode')
