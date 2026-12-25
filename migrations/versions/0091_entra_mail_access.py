"""Separate durable operator approval from interactive Entra sessions."""

from alembic import op

revision = "0091_entra_mail_access"
down_revision = "0090_entra_advisories"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    DO $$
    DECLARE expression text;
    BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
                     'CHECK ((%s) OR action IN (%L,%L))',expression,
                     'ENTRA_MAIL_APPROVED','ENTRA_MAIL_REVOKED');
    END
    $$;

    -- Never promote a session-only subscription to unattended delivery.
    DROP FUNCTION public.bind_entra_advisory(uuid,uuid,uuid,text,timestamptz);
    DROP FUNCTION public.revoke_entra_advisories(uuid,uuid);
    ALTER TABLE public.auth_sessions ADD COLUMN mail_activation uuid;
    ALTER TABLE public.entra_advisory_accounts
      DROP COLUMN session_key, DROP COLUMN deadline, DROP COLUMN revoked,
      ADD COLUMN eligible boolean NOT NULL DEFAULT false,
      ADD COLUMN approved boolean NOT NULL DEFAULT false,
      ADD COLUMN revision uuid NOT NULL DEFAULT gen_random_uuid(),
      ADD CONSTRAINT approved_requires_eligible CHECK (NOT approved OR eligible);

    CREATE FUNCTION public.stop_entra_mail(target uuid, invalidate boolean)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.entra_advisory_accounts SET approved=false,eligible=eligible AND NOT invalidate,
        revision=gen_random_uuid(),pending=NULL,digest=NULL,mailbox=NULL,verified_at=NULL
        WHERE recipient=target;
      UPDATE public.personal_advisory_subscriptions SET enabled=false,generation=gen_random_uuid(),
        verified_at=NULL WHERE principal_id=target;
      DELETE FROM public.personal_advisory_tokens WHERE principal_id=target;
      UPDATE public.personal_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE principal_id=target AND status='PENDING';
    END;
    $$;

    CREATE FUNCTION public.invalidate_mail_profile()
      RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      IF TG_OP='DELETE' OR NEW.last_verified_role IS NULL OR
         NEW.entra_tenant_id<>OLD.entra_tenant_id OR NEW.principal_id<>OLD.principal_id THEN
        FOR target IN SELECT recipient FROM public.entra_advisory_accounts
          WHERE directory=OLD.entra_tenant_id AND object_id=OLD.principal_id FOR UPDATE
        LOOP
          PERFORM public.stop_entra_mail(target,true);
        END LOOP;
      END IF;
      RETURN NULL;
    END;
    $$;
    REVOKE ALL ON FUNCTION public.invalidate_mail_profile() FROM PUBLIC;
    CREATE TRIGGER invalidate_mail_profile AFTER DELETE OR UPDATE ON public.entra_assignment_profiles
      FOR EACH ROW EXECUTE FUNCTION public.invalidate_mail_profile();

    CREATE FUNCTION public.invalidate_entra_mail(keep_activation uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      FOR target IN SELECT recipient FROM public.entra_advisory_accounts
        WHERE activation IS DISTINCT FROM keep_activation AND (eligible OR approved OR mailbox IS NOT NULL
          OR pending IS NOT NULL OR keep_activation IS NULL) ORDER BY recipient FOR UPDATE
      LOOP
        PERFORM public.stop_entra_mail(target,true);
      END LOOP;
    END;
    $$;
    SELECT public.invalidate_entra_mail(NULL);

    CREATE OR REPLACE FUNCTION public.entra_advisory_live(a public.entra_advisory_accounts)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT a.eligible AND a.approved
        AND NOT EXISTS (SELECT 1 FROM public.managed_local_accounts m WHERE m.principal_id=a.object_id)
        AND NOT EXISTS (SELECT 1 FROM public.bootstrap_local_credential b WHERE b.principal_id=a.object_id)
    $$;
    CREATE OR REPLACE FUNCTION public.personal_advisory_recipient(person uuid)
      RETURNS TABLE(address text,verified_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT * FROM public.local_advisory_recipient(person)
        WHERE NOT EXISTS (SELECT 1 FROM public.entra_advisory_accounts WHERE recipient=person)
      UNION ALL
      SELECT a.mailbox,a.verified_at FROM public.entra_advisory_accounts a
        WHERE a.recipient=person AND public.entra_advisory_live(a) AND a.verified_at IS NOT NULL
    $$;

    -- Only a validated managed login establishes eligibility. Compatible role
    -- changes preserve consent. A denied login removes approval and all proofs.
    CREATE FUNCTION public.bind_entra_advisory(directory_id uuid,person uuid,registration uuid,
                                              session_id text)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      IF session_id IS NULL THEN
        SELECT recipient INTO target FROM public.entra_advisory_accounts
          WHERE directory=directory_id AND object_id=person AND activation=registration FOR UPDATE;
        IF FOUND THEN PERFORM public.stop_entra_mail(target,true); END IF;
        UPDATE public.auth_sessions SET mail_activation=NULL
          WHERE principal_id=person AND entra_tenant_id=directory_id;
        RETURN;
      END IF;
      UPDATE public.auth_sessions SET mail_activation=registration
        WHERE id_hash=session_id AND principal_id=person AND entra_tenant_id=directory_id
        AND entra_app_role IN ('admin','analyst','viewer')
        AND least(expires_at,absolute_expires_at)>clock_timestamp();
      IF NOT FOUND THEN RAISE EXCEPTION 'Invalid session'; END IF;
      INSERT INTO public.entra_advisory_accounts(directory,object_id,activation,eligible)
        VALUES(directory_id,person,registration,true)
        ON CONFLICT(directory,object_id,activation) DO UPDATE SET eligible=true;
    END;
    $$;

    CREATE FUNCTION public.entra_mail_permissions(directory_id uuid,registration uuid)
      RETURNS TABLE(person uuid,approved boolean,revision uuid)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT a.object_id,a.approved,a.revision FROM public.entra_advisory_accounts a
      WHERE a.directory=directory_id AND a.activation=registration AND a.eligible
    $$;

    CREATE FUNCTION public.set_entra_mail_permission(directory_id uuid,registration uuid,person uuid,
                                                     expected uuid,allow_mail boolean)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      SELECT recipient INTO target FROM public.entra_advisory_accounts
        WHERE directory=directory_id AND activation=registration AND object_id=person
        AND eligible AND revision=expected AND approved<>allow_mail FOR UPDATE;
      IF NOT FOUND THEN RETURN false; END IF;
      IF allow_mail THEN
        UPDATE public.entra_advisory_accounts SET approved=true,revision=gen_random_uuid()
          WHERE recipient=target;
      ELSE
        PERFORM public.stop_entra_mail(target,false);
      END IF;
      RETURN true;
    END;
    $$;

    REVOKE ALL ON FUNCTION public.stop_entra_mail(uuid,boolean),public.invalidate_entra_mail(uuid),
      public.bind_entra_advisory(uuid,uuid,uuid,text),public.entra_mail_permissions(uuid,uuid),
      public.set_entra_mail_permission(uuid,uuid,uuid,uuid,boolean) FROM PUBLIC;
    """)
    op.execute("""
    CREATE OR REPLACE FUNCTION public.entra_advisory_action(person uuid,session_id text,operation text,
                                                value text,choices text[])
      RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE a public.entra_advisory_accounts%ROWTYPE;
    BEGIN
      SELECT b.* INTO a FROM public.entra_advisory_accounts b
        JOIN public.auth_sessions h ON h.principal_id=b.object_id AND h.entra_tenant_id=b.directory
          AND h.mail_activation=b.activation
        WHERE b.object_id=person AND h.id_hash=session_id
          AND h.entra_app_role IN ('admin','analyst','viewer')
          AND least(h.expires_at,h.absolute_expires_at)>clock_timestamp() FOR UPDATE OF b;
      IF NOT FOUND OR NOT a.eligible THEN RETURN NULL; END IF;
      IF NOT public.entra_advisory_live(a) THEN
        IF operation='status' THEN
          RETURN jsonb_build_object('available',false,'enabled',false,'reason','ENTRA_APPROVAL',
                                    'vendors','[]'::jsonb,'email_masked',NULL,'last_result',NULL);
        END IF;
        RETURN NULL;
      END IF;
      IF operation='request' THEN
        IF value IS NULL OR length(value)>254 OR value !~ '^[^@[:space:]]+@[^@[:space:]]+$'
          OR a.requested_at>clock_timestamp()-interval '1 minute' THEN RETURN NULL; END IF;
        -- Stop the old address immediately, even if the new proof never arrives.
        PERFORM public.configure_personal_advisory_subscription(a.recipient,false,ARRAY[]::text[]);
        DELETE FROM public.personal_advisory_tokens WHERE principal_id=a.recipient;
        UPDATE public.entra_advisory_accounts SET mailbox=NULL,verified_at=NULL,pending=value,
          requested_at=clock_timestamp(),digest=NULL WHERE recipient=a.recipient RETURNING * INTO a;
      ELSIF operation='verify' THEN
        IF a.pending IS NULL OR a.digest IS NULL OR a.digest IS DISTINCT FROM value
          OR a.requested_at<=clock_timestamp()-interval '10 minutes' THEN RETURN NULL; END IF;
        UPDATE public.entra_advisory_accounts SET mailbox=pending,verified_at=clock_timestamp(),
          pending=NULL,digest=NULL WHERE recipient=a.recipient RETURNING * INTO a;
      ELSIF operation IN ('enable','disable') THEN
        IF operation='enable' AND value IS DISTINCT FROM a.verified_at::text THEN RETURN NULL; END IF;
        IF NOT public.configure_personal_advisory_subscription(a.recipient,operation='enable',choices)
          THEN RETURN NULL; END IF;
        IF operation='disable' THEN
          DELETE FROM public.personal_advisory_tokens WHERE principal_id=a.recipient;
        END IF;
      ELSIF operation IS DISTINCT FROM 'status' THEN RETURN NULL;
      END IF;
      RETURN public.personal_advisory_status(a.recipient) || jsonb_build_object(
        'entra',true,'pending',a.pending IS NOT NULL
          AND a.requested_at>clock_timestamp()-interval '10 minutes',
        'verification',a.verified_at::text,
        'reason',CASE WHEN a.verified_at IS NULL THEN 'ENTRA_VERIFY' ELSE NULL END);
    END;
    $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
