"""Retain local account identity for history without retaining removed credentials."""

import sqlalchemy as sa
from alembic import op

revision = "0063_managed_account_removal"
down_revision = "0062_team_registry"
branch_labels = None
depends_on = None

AUDIT_CHECK = (
    "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
    "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
    "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', 'SITE_REMOVED', "
    "'ASSET_REMOVED', 'ASSET_CUSTOMER_CHANGED', 'CUSTOMER_CREATED', 'CUSTOMER_RENAMED', "
    "'SITE_DECOMMISSIONED', 'SITE_DELETED', 'CUSTOMER_RETIRED', 'CUSTOMER_RESTORED', "
    "'CUSTOMER_REMOVED', 'SITE_ID_CHANGED', 'ACCOUNT_CREATED', 'ACCOUNT_BLOCKED', "
    "'ACCOUNT_PASSWORD_RESET', 'ACCOUNT_PASSWORD_CHANGED', 'ACCOUNT_ROLES_CHANGED', "
    "'ACCOUNT_ROLE_CREATED', 'DEVICE_MODEL_ADDED', 'DEVICE_MODEL_RENAMED', "
    "'DEVICE_MODEL_REPLACED', 'DEVICE_MODEL_REMOVED', 'DEVICE_MODEL_CORRECTED', "
    "'ACCOUNT_RECOVERY_EMAIL_VERIFIED', 'ACCOUNT_PASSWORD_RECOVERED', "
    "'ACCOUNT_UNBLOCKED', 'ACCOUNT_REMOVED')"
)


GUARD = r"""
CREATE FUNCTION public.protect_managed_account_removal()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.removed_at IS NOT NULL THEN
        RAISE EXCEPTION 'Removed local account identity is immutable' USING ERRCODE='23514';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    IF NEW.removed_at IS NOT NULL
       AND (NEW.principal_id IS DISTINCT FROM OLD.principal_id OR NEW.username IS DISTINCT FROM OLD.username)
    THEN
        RAISE EXCEPTION 'Removed local account identity cannot change' USING ERRCODE='23514';
    END IF;
    IF NEW.blocked_at IS DISTINCT FROM OLD.blocked_at OR NEW.removed_at IS NOT NULL THEN
        DELETE FROM public.local_recovery_challenges AS c WHERE c.principal_id=OLD.principal_id;
        DELETE FROM public.local_enrollment_mail_jobs AS e WHERE e.principal_id=OLD.principal_id;
        DELETE FROM public.local_reset_mail_jobs AS r WHERE r.principal_id=OLD.principal_id;
    END IF;
    IF NEW.removed_at IS NOT NULL THEN
        DELETE FROM public.local_recovery_addresses AS a WHERE a.principal_id=OLD.principal_id;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.protect_managed_account_removal() FROM PUBLIC;
CREATE TRIGGER managed_account_removal_guard
BEFORE UPDATE OR DELETE ON public.managed_local_accounts
FOR EACH ROW EXECUTE FUNCTION public.protect_managed_account_removal();
"""


def upgrade() -> None:
    op.add_column(
        "managed_local_accounts", sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_managed_removed_account_inactive", "managed_local_accounts",
        "removed_at IS NULL OR (blocked_at IS NOT NULL AND password_hash = '!' "
        "AND temporary_until IS NULL AND roles = ARRAY['viewer']::varchar[])",
    )
    op.execute(GUARD)
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", AUDIT_CHECK)


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM managed_local_accounts WHERE removed_at IS NOT NULL)"
    )):
        raise RuntimeError(
            "Rollback cannot preserve removed account protections; restore an offline backup instead",
        )
    op.execute("DROP TRIGGER managed_account_removal_guard ON public.managed_local_accounts")
    op.execute("DROP FUNCTION public.protect_managed_account_removal()")
    op.drop_constraint("ck_managed_removed_account_inactive", "managed_local_accounts", type_="check")
    op.drop_column("managed_local_accounts", "removed_at")
    # Keep the widened audit check so a successful historical unblock is never lost.
