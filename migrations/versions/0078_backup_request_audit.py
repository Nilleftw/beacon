"""Record an authenticated host-fulfilled backup request."""

from importlib import import_module

from alembic import op

revision = "0078_backup_request_audit"
down_revision = "0077_entra_account_metadata"
branch_labels = None
depends_on = None

old = import_module("migrations.versions.0071_admin_recovery")


def upgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action",
        "audit_events",
        old.old.PREVIOUS[:-1]
        + ", "
        + ", ".join(f"'{action}'" for action in (*old.actions, "ACCOUNT_TEAM_CHANGED", "BACKUP_REQUESTED"))
        + ")",
    )


def downgrade() -> None:
    raise RuntimeError("Refusing to discard recorded backup requests; restore a verified backup.")
