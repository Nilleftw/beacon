"""Store optional user team membership independently of authorization."""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0076_user_team_memberships"
down_revision = "0075_entra_app_roles"
branch_labels = None
depends_on = None

old = import_module("migrations.versions.0071_admin_recovery")


def upgrade() -> None:
    op.create_table(
        "user_team_memberships",
        sa.Column("directory_id", sa.Uuid(), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), primary_key=True),
        sa.Column("team_name", sa.String(120), nullable=False),
        sa.ForeignKeyConstraint(["team_name"], ["team_registry.name"],
                                name="fk_user_team", onupdate="CASCADE", ondelete="RESTRICT"),
    )
    op.create_index("ix_user_team_memberships_team", "user_team_memberships", ["team_name"])
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        old.old.PREVIOUS[:-1] + ", " + ", ".join(f"'{action}'" for action in
        (*old.actions, "ACCOUNT_TEAM_CHANGED")) + ")",
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM user_team_memberships)")):
        raise RuntimeError("Refusing to discard user team memberships; restore a verified backup.")
    op.drop_table("user_team_memberships")
