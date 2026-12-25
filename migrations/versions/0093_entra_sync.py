"""Prevent unattended Entra delivery until automatic authorization is available."""

from alembic import op

revision = "0093_entra_sync"
down_revision = "0092_notification_test"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    -- Cancel previously enrolled Entra recipients and their pending jobs. Local
    -- subscriptions are separate and must not be changed. Preserve delivery history.
    SELECT public.invalidate_entra_mail(NULL);

    -- Neither a stale interactive sign-in nor an administrator's former manual
    -- approval proves that a recipient still has current directory access.
    CREATE OR REPLACE FUNCTION public.entra_advisory_live(a public.entra_advisory_accounts)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT false
    $$;
    CREATE OR REPLACE FUNCTION public.entra_mail_permissions(directory_id uuid,registration uuid)
      RETURNS TABLE(person uuid,approved boolean,revision uuid)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT a.object_id,a.approved,a.revision FROM public.entra_advisory_accounts a WHERE false
    $$;
    CREATE OR REPLACE FUNCTION public.set_entra_mail_permission(directory_id uuid,registration uuid,
             person uuid,expected uuid,allow_mail boolean)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT false
    $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
