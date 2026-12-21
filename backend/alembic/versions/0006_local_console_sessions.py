"""Allow desktop setup sessions before the first administrator exists."""
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column("admin_sessions", "user_id", nullable=True)


def downgrade():
    op.execute("DELETE FROM admin_sessions WHERE user_id IS NULL")
    op.alter_column("admin_sessions", "user_id", nullable=False)
