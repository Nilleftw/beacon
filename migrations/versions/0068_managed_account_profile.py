"""Store optional comments on managed local accounts."""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0068_managed_account_profile"
down_revision = "0067_entra_setup_audit"
branch_labels = None
depends_on = None

PREVIOUS = import_module("migrations.versions.0067_entra_setup_audit")


def upgrade() -> None:
    op.add_column("managed_local_accounts", sa.Column("comment", sa.String(240)))
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    actions = (*PREVIOUS.ENTRA_ACTIONS, "ACCOUNT_EDITED")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        PREVIOUS.PREVIOUS[:-1] + ", " + ", ".join(f"'{action}'" for action in actions) + ")",
    )


def downgrade() -> None:
    has_comments = sa.text("SELECT EXISTS(SELECT 1 FROM managed_local_accounts WHERE comment IS NOT NULL)")
    if op.get_bind().scalar(has_comments):
        raise RuntimeError("Refusing to discard account comments; restore the pre-upgrade backup and image.")
    op.drop_column("managed_local_accounts", "comment")
