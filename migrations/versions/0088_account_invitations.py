"""Local account email invitations: single-use, hashed and worker-scoped."""

from alembic import op

revision = "0088_account_invitations"
down_revision = "0087_external_contacts"
branch_labels = None
depends_on = None

DDL = """
CREATE TABLE public.account_invitations (
 principal_id uuid PRIMARY KEY REFERENCES public.managed_local_accounts(principal_id) ON DELETE CASCADE,
 job_id uuid NOT NULL UNIQUE,
 recipient varchar(254) NOT NULL,
 status text NOT NULL CHECK(status IN ('PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN',
                                       'CANCELLED','EXPIRED','REDEEMED')),
 digest text UNIQUE CHECK(digest ~ '^[0-9a-f]{64}$'),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 lease_until timestamptz
);
REVOKE ALL ON public.account_invitations FROM PUBLIC;
CREATE FUNCTION public.claim_account_invitation(p_digest text)
 RETURNS TABLE(job_id uuid, recipient text, username text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE target uuid;
DECLARE target_username text;
BEGIN
 IF p_digest !~ '^[0-9a-f]{64}$' THEN RETURN; END IF;
 SELECT a.principal_id,a.username INTO target,target_username FROM public.managed_local_accounts a
 JOIN public.account_invitations j USING(principal_id)
 WHERE j.status='PENDING' AND j.expires_at>clock_timestamp() AND a.password_hash='!'
   AND a.temporary_until IS NOT NULL AND a.removed_at IS NULL AND a.blocked_at IS NULL
   AND a.recovery_email_hint=j.recipient
 ORDER BY j.requested_at LIMIT 1 FOR UPDATE OF a SKIP LOCKED;
 IF target IS NULL THEN RETURN; END IF;
 RETURN QUERY UPDATE public.account_invitations j
  SET status='RUNNING',digest=p_digest,lease_until=clock_timestamp()+interval '1 minute',
      expires_at=clock_timestamp()+interval '24 hours'
  WHERE j.principal_id=target AND j.status='PENDING' RETURNING j.job_id,j.recipient::text,target_username;
END $$;
CREATE FUNCTION public.finish_account_invitation(p_job uuid,p_digest text,p_status text)
 RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 UPDATE public.account_invitations j SET status=p_status,lease_until=NULL,
    digest=CASE WHEN p_status='FAILED' THEN NULL ELSE j.digest END
 WHERE j.job_id=p_job AND j.digest=p_digest AND j.status='RUNNING'
  AND p_status IN ('ACCEPTED','FAILED','UNCERTAIN') RETURNING j.status;
$$;
CREATE FUNCTION public.prune_account_invitations()
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 UPDATE public.account_invitations j SET status='EXPIRED',digest=NULL,lease_until=NULL
  WHERE j.expires_at <= clock_timestamp() AND j.status IN ('PENDING','ACCEPTED','UNCERTAIN','RUNNING');
 UPDATE public.account_invitations j SET status='UNCERTAIN',lease_until=NULL
  WHERE j.status='RUNNING' AND j.lease_until<=clock_timestamp();
END $$;
CREATE FUNCTION public.invalidate_account_invitation()
 RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.removed_at IS NOT NULL OR NEW.blocked_at IS NOT NULL
    OR NEW.recovery_email_hint IS DISTINCT FROM OLD.recovery_email_hint
    OR NEW.username IS DISTINCT FROM OLD.username THEN
   UPDATE public.account_invitations SET status='CANCELLED',digest=NULL,lease_until=NULL
    WHERE principal_id=NEW.principal_id AND status<>'REDEEMED';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER invalidate_account_invitation AFTER UPDATE OF
 removed_at,blocked_at,recovery_email_hint,username
 ON public.managed_local_accounts FOR EACH ROW EXECUTE FUNCTION public.invalidate_account_invitation();
REVOKE ALL ON FUNCTION public.claim_account_invitation(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.finish_account_invitation(uuid,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.invalidate_account_invitation() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.prune_account_invitations() FROM PUBLIC;
"""


def upgrade():
    op.execute(DDL)
    op.execute("""
    DO $$ DECLARE expression text; BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
        'CHECK ((%s) OR action IN (%L,%L,%L))', expression,
        'ACCOUNT_INVITATION_REQUESTED','ACCOUNT_INVITATION_CANCELLED','ACCOUNT_INVITATION_REDEEMED');
    END $$;
    """)


def downgrade():
    raise RuntimeError("Destructive downgrade requires backup restore")
