"""Preserve existing fixed sessions. Only new local logins get a renewal ceiling."""
import sqlalchemy as sa
from alembic import op

revision = "0049_local_session_deadline"
down_revision = "0048_cisco_model_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_sessions", sa.Column("absolute_expires_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    # expires_at already holds the earlier, effective deadline.
    op.drop_column("auth_sessions", "absolute_expires_at")
