"""Introduce bounded shared local login admission windows."""

import sqlalchemy as sa
from alembic import op

revision = "0073_login_admission"
down_revision = "0072_password_bootstrap"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "local_login_rate_windows",
        sa.Column("purpose", sa.String(6), primary_key=True),
        sa.Column("dimension", sa.String(7), primary_key=True),
        sa.Column("slot", sa.Integer, primary_key=True),
        sa.Column("window_id", sa.BigInteger, nullable=False),
        sa.Column("attempts", sa.Integer, nullable=False),
        sa.CheckConstraint("purpose IN ('login', 'change')"),
        sa.CheckConstraint(
            "(dimension = 'pair' AND slot BETWEEN 0 AND 8191) "
            "OR (dimension = 'network' AND slot BETWEEN 0 AND 2047) "
            "OR (dimension = 'global' AND slot = 0)"
        ),
        sa.CheckConstraint("attempts BETWEEN 1 AND 120"),
    )


def downgrade() -> None:
    op.drop_table("local_login_rate_windows")
