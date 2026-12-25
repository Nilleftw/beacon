"""One-time Operator configuration of the separate read-only Graph worker."""

from alembic import op

revision = "0095_entra_graph_config"
down_revision = "0094_entra_graph_sync"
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
        'CHECK ((%s) OR action IN (%L,%L,%L,%L))',expression,
        'ENTRA_GRAPH_DRAFT_SAVED','ENTRA_GRAPH_TEST_REQUESTED','ENTRA_GRAPH_ENABLED','ENTRA_GRAPH_DISABLED');
    END $$;
    ALTER TABLE public.entra_sync_context
      ADD COLUMN graph_revision uuid,
      ADD COLUMN graph_enabled boolean NOT NULL DEFAULT false,
      ADD COLUMN graph_test_person uuid,
      ADD COLUMN graph_test_lease uuid,
      ADD COLUMN graph_test_until timestamptz,
      ADD COLUMN graph_test_result text CHECK(graph_test_result IN
        ('PENDING','ALLOWED','DENIED','UNAVAILABLE')),
      ADD COLUMN graph_test_at timestamptz;

    -- All earlier or restored authorization proofs fail closed.
    CREATE OR REPLACE FUNCTION public.entra_advisory_live(a public.entra_advisory_accounts)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT COALESCE(a.eligible AND a.approved AND a.sync_requested AND a.graph_proof_until>clock_timestamp()
        AND EXISTS(SELECT 1 FROM public.entra_sync_context c WHERE c.activation=a.activation
          AND c.directory=a.directory AND c.graph_enabled AND c.graph_revision IS NOT NULL
          AND c.heartbeat>clock_timestamp()-interval '30 seconds')
        AND NOT EXISTS (SELECT 1 FROM public.managed_local_accounts m WHERE m.principal_id=a.object_id)
        AND NOT EXISTS (SELECT 1 FROM public.bootstrap_local_credential b
          WHERE b.principal_id=a.object_id),false)
    $$;
    CREATE OR REPLACE FUNCTION public.bind_entra_sync_context(directory_id uuid,app_id uuid,registration uuid)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      INSERT INTO public.entra_sync_context(directory,application,activation)
        VALUES(directory_id,app_id,registration)
      ON CONFLICT(singleton) DO UPDATE SET directory=excluded.directory,application=excluded.application,
        activation=excluded.activation,heartbeat=NULL,result=NULL,graph_revision=NULL,graph_enabled=false,
        graph_test_person=NULL,graph_test_lease=NULL,graph_test_until=NULL,
        graph_test_result=NULL,graph_test_at=NULL
        WHERE (entra_sync_context.directory,entra_sync_context.application,entra_sync_context.activation)
          IS DISTINCT FROM (excluded.directory,excluded.application,excluded.activation);
    END;
    $$;
    CREATE OR REPLACE FUNCTION public.entra_sync_status()
      RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT COALESCE((SELECT CASE WHEN NOT graph_enabled OR heartbeat IS NULL
          OR heartbeat<clock_timestamp()-interval '30 seconds' THEN 'OFFLINE'
        WHEN result IS NULL THEN 'WAITING' ELSE result END
        FROM public.entra_sync_context),'OFFLINE')
    $$;
    CREATE FUNCTION public.entra_graph_config_status()
      RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT COALESCE((SELECT jsonb_build_object('revision',graph_revision,'enabled',graph_enabled,
        'test',CASE WHEN graph_test_result='PENDING' AND graph_test_until<clock_timestamp()
          THEN 'UNAVAILABLE' ELSE graph_test_result END,
        'test_fresh',COALESCE(graph_test_at>clock_timestamp()-interval '15 minutes',false),
        'worker_ready',COALESCE(heartbeat>clock_timestamp()-interval '30 seconds',false),
        'candidates',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',a.object_id,
          'name',COALESCE(p.display_name,p.account_handle,a.object_id::text),
          'handle',p.account_handle) ORDER BY p.display_name,a.object_id)
          FROM public.entra_advisory_accounts a LEFT JOIN public.entra_assignment_profiles p
            ON p.entra_tenant_id=a.directory AND p.principal_id=a.object_id
          WHERE a.activation=entra_sync_context.activation AND a.directory=entra_sync_context.directory
            AND a.eligible),'[]'::jsonb))
        FROM public.entra_sync_context),'{}'::jsonb)
    $$;
    CREATE FUNCTION public.configure_entra_graph(registration uuid,draft uuid)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      UPDATE public.entra_sync_context SET graph_revision=draft,graph_enabled=false,
        graph_test_person=NULL,graph_test_lease=NULL,graph_test_until=NULL,graph_test_result=NULL,
        graph_test_at=NULL,heartbeat=NULL,result=NULL WHERE activation=registration;
      IF NOT FOUND THEN RETURN false; END IF;
      FOR target IN SELECT recipient FROM public.entra_advisory_accounts ORDER BY recipient FOR UPDATE LOOP
        PERFORM public.stop_entra_mail(target,false);
      END LOOP;
      RETURN true;
    END;
    $$;
    CREATE FUNCTION public.request_entra_graph_test(registration uuid,draft uuid,person uuid)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.entra_sync_context c SET graph_test_person=person,graph_test_lease=NULL,
         graph_test_until=clock_timestamp()+interval '60 seconds',
         graph_test_result='PENDING',graph_test_at=NULL
      WHERE activation=registration AND graph_revision=draft AND NOT graph_enabled
        AND (graph_test_result IS DISTINCT FROM 'PENDING' OR graph_test_until<clock_timestamp())
        AND EXISTS(SELECT 1 FROM public.entra_advisory_accounts a WHERE a.object_id=person
          AND a.activation=c.activation AND a.directory=c.directory AND a.eligible);
      RETURN FOUND;
    END;
    $$;
    CREATE FUNCTION public.enable_entra_graph(registration uuid,draft uuid)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.entra_sync_context SET graph_enabled=true,result='AVAILABLE'
      WHERE activation=registration AND graph_revision=draft AND graph_test_result='ALLOWED'
        AND graph_test_at>clock_timestamp()-interval '15 minutes'
        AND heartbeat>clock_timestamp()-interval '30 seconds';
      RETURN FOUND;
    END;
    $$;
    CREATE FUNCTION public.entra_graph_heartbeat(draft uuid)
      RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.entra_sync_context SET heartbeat=clock_timestamp() WHERE graph_revision=draft
    $$;
    CREATE FUNCTION public.claim_entra_graph_test(draft uuid)
      RETURNS TABLE(person uuid,directory uuid,application uuid,activation uuid,lease uuid)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.entra_sync_context c SET graph_test_lease=gen_random_uuid()
      WHERE graph_revision=draft AND NOT graph_enabled AND graph_test_result='PENDING'
        AND graph_test_lease IS NULL AND graph_test_until>clock_timestamp()
      RETURNING c.graph_test_person,c.directory,c.application,c.activation,c.graph_test_lease
    $$;
    CREATE FUNCTION public.finish_entra_graph_test(draft uuid,registration uuid,proof_lease uuid,outcome text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      IF outcome NOT IN ('ALLOWED','DENIED','UNAVAILABLE') THEN RETURN false; END IF;
      UPDATE public.entra_sync_context SET graph_test_result=outcome,graph_test_at=clock_timestamp(),
        graph_test_lease=NULL,graph_test_person=NULL,heartbeat=clock_timestamp()
      WHERE graph_revision=draft AND activation=registration AND graph_test_lease=proof_lease
        AND graph_test_until>clock_timestamp() AND graph_test_result='PENDING' AND NOT graph_enabled;
      RETURN FOUND;
    END;
    $$;
    -- The old v0094 functions become private implementation helpers only. Wrappers
    -- lock the configuration first and reject disabled or mismatched credential revisions.
    CREATE FUNCTION public.claim_entra_graph_target(draft uuid)
      RETURNS TABLE(recipient uuid,person uuid,directory uuid,application uuid,activation uuid,
                    lease uuid,request uuid)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      PERFORM c.singleton FROM public.entra_sync_context c WHERE c.graph_enabled
        AND c.graph_revision=draft FOR UPDATE;
      IF FOUND THEN RETURN QUERY SELECT * FROM public.claim_entra_sync_target(); END IF;
    END;
    $$;
    CREATE FUNCTION public.finish_entra_graph_target(draft uuid,target uuid,proof_lease uuid,
                                                    request_id uuid,outcome text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      PERFORM c.singleton FROM public.entra_sync_context c WHERE c.graph_enabled
        AND c.graph_revision=draft FOR UPDATE;
      IF NOT FOUND THEN RETURN false; END IF;
      RETURN public.finish_entra_sync_target(target,proof_lease,request_id,outcome);
    END;
    $$;
    DO $$ BEGIN
      IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='fortiwatch_entra_sync') THEN
        REVOKE EXECUTE ON FUNCTION public.entra_sync_heartbeat(),public.claim_entra_sync_target(),
          public.finish_entra_sync_target(uuid,uuid,uuid,text) FROM fortiwatch_entra_sync;
      END IF;
    END $$;
    REVOKE ALL ON FUNCTION public.entra_graph_config_status(),public.configure_entra_graph(uuid,uuid),
      public.request_entra_graph_test(uuid,uuid,uuid),public.enable_entra_graph(uuid,uuid),
      public.entra_graph_heartbeat(uuid),public.claim_entra_graph_test(uuid),
      public.finish_entra_graph_test(uuid,uuid,uuid,text),public.claim_entra_graph_target(uuid),
      public.finish_entra_graph_target(uuid,uuid,uuid,uuid,text) FROM PUBLIC;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
