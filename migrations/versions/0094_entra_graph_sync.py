"""Authorization proofs from a dedicated read-only Graph worker."""

from alembic import op

revision = "0094_entra_graph_sync"
down_revision = "0093_entra_sync"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE public.entra_sync_context (
      singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
      directory uuid NOT NULL, application uuid NOT NULL, activation uuid NOT NULL,
      heartbeat timestamptz, result text CHECK(result IN ('AVAILABLE','UNAVAILABLE'))
    );
    ALTER TABLE public.entra_advisory_accounts
      ADD COLUMN sync_requested boolean NOT NULL DEFAULT false,
      ADD COLUMN sync_due timestamptz NOT NULL DEFAULT clock_timestamp(),
      ADD COLUMN sync_lease uuid, ADD COLUMN sync_lease_until timestamptz,
      ADD COLUMN graph_proof_until timestamptz,
      ADD COLUMN dispatch_request uuid, ADD COLUMN dispatch_batch uuid,
      ADD COLUMN dispatch_proof uuid;
    REVOKE ALL ON TABLE public.entra_sync_context FROM PUBLIC;

    CREATE OR REPLACE FUNCTION public.stop_entra_mail(target uuid, invalidate boolean)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.entra_advisory_accounts SET approved=false,eligible=eligible AND NOT invalidate,
        revision=gen_random_uuid(),pending=NULL,digest=NULL,mailbox=NULL,verified_at=NULL,
        sync_requested=false,sync_lease=NULL,sync_lease_until=NULL,graph_proof_until=NULL,
        dispatch_request=NULL,dispatch_batch=NULL,dispatch_proof=NULL WHERE recipient=target;
      UPDATE public.personal_advisory_subscriptions SET enabled=false,generation=gen_random_uuid(),
        verified_at=NULL WHERE principal_id=target;
      DELETE FROM public.personal_advisory_tokens WHERE principal_id=target;
      UPDATE public.personal_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE principal_id=target AND status='PENDING';
    END;
    $$;
    CREATE OR REPLACE FUNCTION public.invalidate_entra_mail(keep_activation uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      DELETE FROM public.entra_sync_context WHERE activation IS DISTINCT FROM keep_activation
        OR keep_activation IS NULL;
      FOR target IN SELECT recipient FROM public.entra_advisory_accounts
        WHERE activation IS DISTINCT FROM keep_activation AND (eligible OR approved OR mailbox IS NOT NULL
          OR pending IS NOT NULL OR keep_activation IS NULL) ORDER BY recipient FOR UPDATE
      LOOP
        PERFORM public.stop_entra_mail(target,true);
      END LOOP;
    END;
    $$;
    CREATE FUNCTION public.bind_entra_sync_context(directory_id uuid,app_id uuid,registration uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      INSERT INTO public.entra_sync_context(directory,application,activation)
        VALUES(directory_id,app_id,registration)
      ON CONFLICT(singleton) DO UPDATE SET directory=excluded.directory,application=excluded.application,
        activation=excluded.activation,heartbeat=NULL,result=NULL
        WHERE (entra_sync_context.directory,entra_sync_context.application,entra_sync_context.activation)
          IS DISTINCT FROM (excluded.directory,excluded.application,excluded.activation);
    END;
    $$;
    CREATE FUNCTION public.entra_sync_status()
      RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT COALESCE((SELECT CASE WHEN heartbeat IS NULL OR heartbeat<clock_timestamp()-interval '30 seconds'
        THEN 'OFFLINE' WHEN result IS NULL THEN 'WAITING' ELSE result END
        FROM public.entra_sync_context),'OFFLINE')
    $$;
    CREATE OR REPLACE FUNCTION public.entra_advisory_live(a public.entra_advisory_accounts)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT COALESCE(a.eligible AND a.approved AND a.sync_requested AND a.graph_proof_until>clock_timestamp()
        AND EXISTS(SELECT 1 FROM public.entra_sync_context c WHERE c.activation=a.activation
          AND c.directory=a.directory AND c.heartbeat>clock_timestamp()-interval '30 seconds')
        AND NOT EXISTS (SELECT 1 FROM public.managed_local_accounts m WHERE m.principal_id=a.object_id)
        AND NOT EXISTS (SELECT 1 FROM public.bootstrap_local_credential b
          WHERE b.principal_id=a.object_id),false)
    $$;
    CREATE FUNCTION public.entra_sync_heartbeat()
      RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.entra_sync_context SET heartbeat=clock_timestamp()
    $$;
    CREATE FUNCTION public.claim_entra_sync_target()
      RETURNS TABLE(recipient uuid,person uuid,directory uuid,application uuid,activation uuid,
                    lease uuid,request uuid)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      WITH selected AS (
        SELECT a.recipient,c.application FROM public.entra_advisory_accounts a
        JOIN public.entra_sync_context c ON c.directory=a.directory AND c.activation=a.activation
        WHERE a.eligible AND a.sync_requested AND a.sync_due<=clock_timestamp()
          AND (a.sync_lease_until IS NULL OR a.sync_lease_until<=clock_timestamp())
        ORDER BY (a.dispatch_request IS NOT NULL AND a.dispatch_proof IS NULL) DESC, a.sync_due,a.recipient
        LIMIT 1 FOR UPDATE OF a SKIP LOCKED
      )
      UPDATE public.entra_advisory_accounts a SET sync_lease=gen_random_uuid(),
        sync_lease_until=clock_timestamp()+interval '20 seconds'
      FROM selected s WHERE a.recipient=s.recipient
      RETURNING a.recipient,a.object_id,a.directory,s.application,a.activation,a.sync_lease,a.dispatch_request
    $$;
    CREATE FUNCTION public.finish_entra_sync_target(target uuid,proof_lease uuid,request_id uuid,outcome text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE a public.entra_advisory_accounts%ROWTYPE;
    BEGIN
      IF outcome NOT IN ('ALLOWED','DENIED','UNAVAILABLE') THEN RETURN false; END IF;
      -- Serialize with activation replacement in the same context/account lock order.
      PERFORM c.singleton FROM public.entra_sync_context c WHERE c.activation=(
        SELECT b.activation FROM public.entra_advisory_accounts b WHERE b.recipient=target)
        FOR UPDATE;
      IF NOT FOUND THEN RETURN false; END IF;
      SELECT b.* INTO a FROM public.entra_advisory_accounts b
      JOIN public.entra_sync_context c ON c.activation=b.activation AND c.directory=b.directory
      WHERE b.recipient=target AND b.sync_lease=proof_lease AND b.sync_lease_until>clock_timestamp()
        AND b.eligible AND b.sync_requested FOR UPDATE OF b;
      IF NOT FOUND THEN RETURN false; END IF;
      UPDATE public.entra_sync_context SET result=CASE WHEN outcome='UNAVAILABLE' THEN 'UNAVAILABLE'
        ELSE 'AVAILABLE' END,heartbeat=clock_timestamp() WHERE activation=a.activation;
      IF outcome='DENIED' THEN
        PERFORM public.stop_entra_mail(target,true);
      ELSE
        UPDATE public.entra_advisory_accounts SET approved=outcome='ALLOWED',
          graph_proof_until=CASE WHEN outcome='ALLOWED' THEN clock_timestamp()+interval '40 seconds' END,
          dispatch_proof=CASE WHEN outcome='ALLOWED' AND dispatch_request=request_id THEN request_id END,
          sync_lease=NULL,sync_lease_until=NULL,
          sync_due=CASE WHEN dispatch_request IS DISTINCT FROM request_id THEN clock_timestamp()
                        WHEN outcome='UNAVAILABLE' THEN clock_timestamp()+interval '30 seconds'
                        ELSE clock_timestamp()+interval '15 seconds' END
          WHERE recipient=target;
      END IF;
      RETURN true;
    END;
    $$;
    -- Identify only a currently claimed batch; never return the recipient identity.
    CREATE FUNCTION public.request_personal_advisory_recheck(batch uuid,destination text)
      RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      SELECT j.principal_id INTO target FROM public.personal_advisory_jobs j
        JOIN public.personal_advisory_subscriptions s USING(principal_id,generation)
        JOIN LATERAL public.personal_advisory_recipient(s.principal_id) r ON r.verified_at=s.verified_at
        WHERE j.batch_id=batch AND j.status='RUNNING' AND j.lease_until>clock_timestamp()
          AND s.enabled AND r.address=destination LIMIT 1;
      IF NOT FOUND THEN RETURN 'DENIED'; END IF;
      UPDATE public.entra_advisory_accounts SET dispatch_request=gen_random_uuid(),
        dispatch_batch=batch,dispatch_proof=NULL,sync_due=clock_timestamp()
        WHERE recipient=target AND public.entra_advisory_live(entra_advisory_accounts);
      IF FOUND THEN RETURN 'WAIT'; END IF;
      IF EXISTS(SELECT 1 FROM public.entra_advisory_accounts WHERE recipient=target) THEN
        RETURN 'DENIED'; END IF;
      RETURN 'LOCAL';
    END;
    $$;
    CREATE FUNCTION public.personal_advisory_recheck_status(batch uuid)
      RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT COALESCE((SELECT CASE WHEN NOT a.eligible OR NOT a.sync_requested THEN 'DENIED'
        WHEN a.dispatch_batch=batch AND a.dispatch_request=a.dispatch_proof
          AND public.entra_advisory_live(a) THEN 'READY' ELSE 'WAIT' END
        FROM public.entra_advisory_accounts a
        JOIN public.personal_advisory_jobs j ON j.principal_id=a.recipient
        WHERE j.batch_id=batch AND j.status='RUNNING' LIMIT 1),'DENIED')
    $$;
    CREATE OR REPLACE FUNCTION public.personal_advisory_dispatch(batch uuid,destination text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      SELECT j.principal_id INTO target FROM public.personal_advisory_jobs j
        JOIN public.personal_advisory_subscriptions s USING(principal_id,generation)
        JOIN LATERAL public.personal_advisory_recipient(s.principal_id) r ON r.verified_at=s.verified_at
        WHERE j.batch_id=batch AND j.status='RUNNING' AND j.lease_until>clock_timestamp()
          AND s.enabled AND r.address=destination LIMIT 1;
      IF FOUND THEN
        IF NOT EXISTS(SELECT 1 FROM public.entra_advisory_accounts WHERE recipient=target) THEN
          RETURN true; END IF;
        UPDATE public.entra_advisory_accounts SET dispatch_proof=NULL,
          dispatch_request=NULL,dispatch_batch=NULL
          WHERE recipient=target AND dispatch_batch=batch AND dispatch_proof=dispatch_request
          AND public.entra_advisory_live(entra_advisory_accounts);
        IF FOUND THEN RETURN true; END IF;
      END IF;
      UPDATE public.personal_advisory_jobs SET status='CANCELLED',
        completed_at=clock_timestamp(),lease_until=NULL
        WHERE batch_id=batch AND status='RUNNING' AND lease_until>clock_timestamp();
      RETURN false;
    END;
    $$;
    REVOKE ALL ON FUNCTION public.bind_entra_sync_context(uuid,uuid,uuid),public.entra_sync_status(),
      public.entra_sync_heartbeat(),public.claim_entra_sync_target(),
      public.finish_entra_sync_target(uuid,uuid,uuid,text),public.request_personal_advisory_recheck(uuid,text),
      public.personal_advisory_recheck_status(uuid) FROM PUBLIC;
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
      IF operation='sync' THEN
        UPDATE public.entra_advisory_accounts SET sync_requested=true,sync_due=clock_timestamp()
          WHERE recipient=a.recipient RETURNING * INTO a;
        operation='status';
      END IF;
      IF NOT public.entra_advisory_live(a) THEN
        IF operation='disable' THEN
          PERFORM public.stop_entra_mail(a.recipient,false);
          RETURN jsonb_build_object('available',false,'enabled',false,'reason','ENTRA_SYNC_REQUIRED',
                                    'vendors','[]'::jsonb,'email_masked',NULL,'last_result',NULL,'sync',false);
        END IF;
        IF operation='status' THEN
          RETURN jsonb_build_object('available',false,'enabled',COALESCE((SELECT enabled FROM
             public.personal_advisory_subscriptions WHERE principal_id=a.recipient),false),
             'reason',CASE WHEN a.sync_requested THEN 'ENTRA_SYNC_PENDING' ELSE 'ENTRA_SYNC_REQUIRED' END,
             'vendors','[]'::jsonb,'email_masked',NULL,'last_result',NULL,'sync',a.sync_requested,
             'sync_status',public.entra_sync_status());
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
