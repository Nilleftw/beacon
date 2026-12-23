"""Store explicitly registered global team names independently of inventory."""

import sqlalchemy as sa
from alembic import op

revision = "0062_team_registry"
down_revision = "0061_entra_account_label"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "team_registry",
        sa.Column("name", sa.String(120), primary_key=True),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("length(name) > 0 AND name = btrim(name)", name="ck_team_registry_name"),
    )
    op.create_index("uq_team_registry_name_ci", "team_registry", [sa.text("lower(name)")], unique=True)


def downgrade() -> None:
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM team_registry)")):
        raise RuntimeError("Rollback would remove standalone teams; keep a verified export before rollback")
    op.drop_table("team_registry")
