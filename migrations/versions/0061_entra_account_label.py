"""Store optional display-only Entra account labels for session lifetime."""

import sqlalchemy as sa
from alembic import op

revision = "0061_entra_account_label"
down_revision = "0060_bootstrap_recovery_ready"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "auth_sessions", sa.Column("entra_account_label", sa.String(length=131), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("auth_sessions", "entra_account_label")
