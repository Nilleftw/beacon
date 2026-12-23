"""Allow audited administrative recovery and unverified address suggestions."""
from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0071_admin_recovery"
down_revision = "0070_recovery_link"
branch_labels = None
depends_on = None

old = import_module("migrations.versions.0067_entra_setup_audit")
actions = (*old.ENTRA_ACTIONS, "ACCOUNT_EDITED", "ACCOUNT_RECOVERY_REQUESTED")


def upgrade() -> None:
    op.execute("ALTER TABLE public.managed_local_accounts "
               "ADD COLUMN IF NOT EXISTS recovery_email_hint varchar(254)")
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        old.PREVIOUS[:-1] + ", " + ", ".join(f"'{action}'" for action in actions) + ")",
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM managed_local_accounts WHERE recovery_email_hint IS NOT NULL)"
    )):
        raise RuntimeError("Refusing to discard recovery email suggestions; restore the pre-upgrade backup.")
    op.drop_column("managed_local_accounts", "recovery_email_hint")
