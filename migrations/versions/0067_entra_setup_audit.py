"""Recognize installation SSO setup events without retaining credentials."""

from importlib import import_module

from alembic import op

revision = "0067_entra_setup_audit"
down_revision = "0066_finding_assignments"
branch_labels = None
depends_on = None

PREVIOUS = import_module("migrations.versions.0063_managed_account_removal").AUDIT_CHECK
ENTRA_ACTIONS = (
    "ENTRA_SETUP_DRAFT_SUBMITTED", "ENTRA_SETUP_TEST_VERIFIED",
    "ENTRA_SETUP_ACTIVATION_REQUESTED", "ENTRA_SETUP_DEACTIVATION_REQUESTED",
)


def upgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        PREVIOUS[:-1] + ", " + ", ".join(f"'{action}'" for action in ENTRA_ACTIONS) + ")",
    )


def downgrade() -> None:
    # Preserve the append-only audit history across a code rollback.
    pass
