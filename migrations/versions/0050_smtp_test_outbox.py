"""Add an isolated synthetic-test SMTP delivery queue; no application grants."""
import sqlalchemy as sa
from alembic import op

revision = "0050_smtp_test_outbox"
down_revision = "0049_local_session_deadline"
branch_labels = None
depends_on = None

TABLE = "smtp_test_outbox"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("recipient", sa.String(254)),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.CheckConstraint("attempts BETWEEN 0 AND 3", name="smtp_test_outbox_attempt_bounds"),
        sa.CheckConstraint(
            "(status = 'PENDING' AND recipient IS NOT NULL AND lease_until IS NULL) OR "
            "(status = 'RUNNING' AND recipient IS NOT NULL AND lease_until IS NOT NULL) OR "
            "(status IN ('ACCEPTED', 'FAILED', 'UNCERTAIN') AND recipient IS NULL AND lease_until IS NULL)",
            name="smtp_test_outbox_state_shape",
        ),
    )
    op.create_index("ix_smtp_test_outbox_claim", TABLE, ["status", "next_attempt_at", "id"])
    op.create_index("ix_smtp_test_outbox_leases", TABLE, ["status", "lease_until", "id"])


def downgrade() -> None:
    # Old builds do not have a queue. A downgrade must never replay dropped work.
    op.drop_table(TABLE)
