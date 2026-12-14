"""Keep original feed feature vectors without retaining sensitive raw URLs."""
from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("threat_indicators", sa.Column("features", sa.JSON(), nullable=True))
    op.add_column("threat_indicators", sa.Column("feature_schema_version", sa.String(16), nullable=True))


def downgrade():
    op.drop_column("threat_indicators", "feature_schema_version")
    op.drop_column("threat_indicators", "features")
