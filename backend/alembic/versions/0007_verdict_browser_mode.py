"""Record what the browser did with each verdict (alert only or warning page)."""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("verdicts", sa.Column("browser_mode", sa.String(16), nullable=True))


def downgrade():
    op.drop_column("verdicts", "browser_mode")
