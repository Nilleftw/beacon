"""Private, activation-bound Entra mailbox proofs and session leases."""

from alembic import op

revision = "0090_entra_advisories"
down_revision = "0089_personal_advisories"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE public.entra_advisory_accounts (
      recipient uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      directory uuid NOT NULL, object_id uuid NOT NULL, activation uuid NOT NULL,
      revoked boolean NOT NULL DEFAULT false,
      session_key text, deadline timestamptz NOT NULL,
      mailbox text, verified_at timestamptz,
      pending text, requested_at timestamptz, digest text,
      UNIQUE(directory,object_id,activation),
      CHECK ((mailbox IS NULL) = (verified_at IS NULL)),
      CHECK (length(mailbox)<=254 AND length(pending)<=254 AND length(digest)=64)
    );
    REVOKE ALL ON public.entra_advisory_accounts FROM PUBLIC;

    -- Only managed, global Beacon roles qualify. The deployment test overlay
    -- and manual workspace grants cannot authorize a global evidence snapshot.
    CREATE FUNCTION public.entra_advisory_live(a public.entra_advisory_accounts)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT a.deadline>clock_timestamp() AND NOT EXISTS (
        SELECT 1 FROM public.entra_advisory_accounts block
        WHERE block.directory=a.directory AND block.object_id=a.object_id AND block.revoked
      ) AND EXISTS (
        SELECT 1 FROM public.auth_sessions h WHERE h.id_hash=a.session_key
        AND h.entra_tenant_id=a.directory AND h.principal_id=a.object_id
        AND h.entra_app_role IN ('admin','analyst','viewer')
        AND least(h.expires_at,h.absolute_expires_at,h.created_at+interval '30 minutes')>clock_timestamp()
      ) AND NOT EXISTS (SELECT 1 FROM public.managed_local_accounts m WHERE m.principal_id=a.object_id)
        AND NOT EXISTS (SELECT 1 FROM public.bootstrap_local_credential b WHERE b.principal_id=a.object_id)
    $$;
    ALTER FUNCTION public.personal_advisory_recipient(uuid) RENAME TO local_advisory_recipient;
    CREATE FUNCTION public.personal_advisory_recipient(person uuid)
      RETURNS TABLE(address text,verified_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT * FROM public.local_advisory_recipient(person)
        WHERE NOT EXISTS (SELECT 1 FROM public.entra_advisory_accounts WHERE recipient=person)
      UNION ALL
      SELECT a.mailbox,a.verified_at FROM public.entra_advisory_accounts a
        WHERE a.recipient=person AND public.entra_advisory_live(a)
          AND a.verified_at>clock_timestamp()-interval '7 days'
    $$;

    -- Called only after a validated callback. A new sign-in never revives a
    -- pending batch or transfers a challenge from an earlier browser.
    CREATE FUNCTION public.bind_entra_advisory(directory_id uuid,person uuid,registration uuid,
                                              session_id text,valid_until timestamptz)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      IF session_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.auth_sessions h WHERE h.id_hash=session_id AND h.principal_id=person
        AND h.entra_tenant_id=directory_id AND h.entra_app_role IN ('admin','analyst','viewer')
      ) THEN RAISE EXCEPTION 'Invalid session'; END IF;
      INSERT INTO public.entra_advisory_accounts AS a
        (directory,object_id,activation,session_key,deadline)
        VALUES(directory_id,person,registration,session_id,valid_until)
        ON CONFLICT(directory,object_id,activation) DO UPDATE SET
          session_key=excluded.session_key,deadline=excluded.deadline,pending=NULL,digest=NULL
        RETURNING recipient INTO target;
      UPDATE public.personal_advisory_subscriptions SET generation=gen_random_uuid(),
        enabled_at=clock_timestamp(),enabled=enabled AND session_id IS NOT NULL
        WHERE principal_id=target;
      UPDATE public.personal_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE principal_id=target AND status='PENDING';
      IF session_id IS NULL THEN
        UPDATE public.entra_advisory_accounts SET mailbox=NULL,verified_at=NULL WHERE recipient=target;
        DELETE FROM public.personal_advisory_tokens WHERE principal_id=target;
      END IF;
    END;
    $$;

    -- Owner-only emergency stop. Retain the block across registration rotations.
    CREATE FUNCTION public.revoke_entra_advisories(directory_id uuid,person uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      INSERT INTO public.entra_advisory_accounts(directory,object_id,activation,deadline,revoked)
        VALUES(directory_id,person,'00000000-0000-0000-0000-000000000000',clock_timestamp(),true)
        ON CONFLICT(directory,object_id,activation) DO UPDATE SET revoked=true;
      FOR target IN UPDATE public.entra_advisory_accounts SET session_key=NULL,
        pending=NULL,digest=NULL,mailbox=NULL,verified_at=NULL
        WHERE directory=directory_id AND object_id=person RETURNING recipient
      LOOP
        UPDATE public.personal_advisory_subscriptions SET enabled=false,generation=gen_random_uuid()
          WHERE principal_id=target;
        DELETE FROM public.personal_advisory_tokens WHERE principal_id=target;
        UPDATE public.personal_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp()
          WHERE principal_id=target AND status='PENDING';
      END LOOP;
      DELETE FROM public.auth_sessions WHERE entra_tenant_id=directory_id AND principal_id=person;
    END;
    $$;

    CREATE FUNCTION public.entra_advisory_action(person uuid,session_id text,operation text,
                                                value text,choices text[])
      RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE a public.entra_advisory_accounts%ROWTYPE;
    BEGIN
      SELECT * INTO a FROM public.entra_advisory_accounts
        WHERE object_id=person AND session_key=session_id FOR UPDATE;
      IF NOT FOUND OR NOT public.entra_advisory_live(a) THEN RETURN NULL; END IF;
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
        'verification',a.verified_at::text,'deadline',a.deadline,
        'reason',CASE WHEN a.verified_at IS NULL OR
          a.verified_at<=clock_timestamp()-interval '7 days' THEN 'ENTRA_VERIFY' ELSE NULL END);
    END;
    $$;

    CREATE FUNCTION public.claim_entra_advisory_code(proof text)
      RETURNS TABLE(address text) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.entra_advisory_accounts a SET digest=proof
        WHERE a.recipient=(SELECT b.recipient FROM public.entra_advisory_accounts b
          WHERE b.pending IS NOT NULL AND b.digest IS NULL
          AND b.requested_at>clock_timestamp()-interval '10 minutes' AND public.entra_advisory_live(b)
          ORDER BY b.requested_at LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING a.pending
    $$;

    -- Close the claim-to-render window. Keep this check separate from the
    -- durable RUNNING transaction so a worker crash cannot replay SMTP DATA.
    CREATE FUNCTION public.personal_advisory_dispatch(batch uuid,destination text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      IF EXISTS (SELECT 1 FROM public.personal_advisory_jobs j
        JOIN public.personal_advisory_subscriptions s USING(principal_id,generation)
        JOIN LATERAL public.personal_advisory_recipient(s.principal_id) r ON r.verified_at=s.verified_at
        WHERE j.batch_id=batch AND j.status='RUNNING' AND j.lease_until>clock_timestamp()
          AND s.enabled AND r.address=destination) THEN RETURN true; END IF;
      UPDATE public.personal_advisory_jobs SET status='CANCELLED',
        completed_at=clock_timestamp(),lease_until=NULL
        WHERE batch_id=batch AND status='RUNNING' AND lease_until>clock_timestamp();
      RETURN false;
    END;
    $$;
    REVOKE ALL ON FUNCTION public.revoke_entra_advisories(uuid,uuid),
      public.entra_advisory_live(public.entra_advisory_accounts),
      public.personal_advisory_recipient(uuid),public.bind_entra_advisory(uuid,uuid,uuid,text,timestamptz),
      public.entra_advisory_action(uuid,text,text,text,text[]),public.claim_entra_advisory_code(text),
      public.personal_advisory_dispatch(uuid,text) FROM PUBLIC;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
