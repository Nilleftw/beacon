"""One owner-controlled credential binding for the designated bootstrap Operator."""
import sqlalchemy as sa
from alembic import op

revision = "0056_bootstrap_credential"
down_revision = "0055_recovery_http_boundary"
branch_labels = None
depends_on = None

TABLE = "bootstrap_local_credential"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("singleton", sa.Boolean(), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(80), nullable=False),
        sa.Column("auth_mode", sa.String(8), nullable=False),
        sa.Column("state", sa.String(8), nullable=False),
        sa.Column("password_hash", sa.String(256), nullable=False),
        sa.Column("tombstone_hash", sa.String(256), nullable=False),
        sa.Column("backup_id", sa.Uuid(), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("singleton = true", name="bootstrap_credential_singleton"),
        sa.CheckConstraint("auth_mode IN ('local', 'hybrid')", name="bootstrap_credential_mode"),
        sa.CheckConstraint(
            "(state = 'PENDING' AND activated_at IS NULL) OR (state = 'ACTIVE' AND activated_at IS NOT NULL)",
            name="bootstrap_credential_state",
        ),
        sa.CheckConstraint("password_hash <> tombstone_hash", name="bootstrap_credential_distinct"),
    )


def downgrade() -> None:
    # Never drop the binding from an installation where a cutover was prepared.
    op.execute(f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM public.{TABLE}) THEN
                RAISE EXCEPTION 'Bootstrap credential binding exists; use the offline restore gate.';
            END IF;
        END;
        $$;
    """)
    op.drop_table(TABLE)
