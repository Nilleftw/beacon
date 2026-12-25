"""Own-mailbox advisory subscriptions and immutable current-publication provenance."""

from alembic import op

revision = "0089_personal_advisories"
down_revision = "0088_account_invitations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE public.advisory_live_publications (
      vendor varchar(40) NOT NULL, vendor_advisory_id varchar(64) NOT NULL,
      first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(), published_date date NOT NULL,
      published_at timestamptz, source_kind text NOT NULL
        CHECK (source_kind IN ('FORTINET_RSS','CISCO_CHANGES','MSRC_CURRENT')),
      PRIMARY KEY (vendor,vendor_advisory_id),
      FOREIGN KEY (vendor,vendor_advisory_id) REFERENCES public.advisories(vendor,vendor_advisory_id)
    );
    CREATE TABLE public.personal_advisory_subscriptions (
      principal_id uuid PRIMARY KEY, generation uuid NOT NULL, verified_at timestamptz,
      enabled boolean NOT NULL DEFAULT false, vendors text[] NOT NULL,
      enabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      next_digest_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      CHECK (vendors <@ ARRAY['fortinet','cisco','microsoft']::text[]),
      CHECK (NOT enabled OR (verified_at IS NOT NULL AND cardinality(vendors)>0))
    );
    CREATE TABLE public.personal_advisory_jobs (
      id uuid PRIMARY KEY, principal_id uuid NOT NULL, generation uuid NOT NULL,
      vendor varchar(40) NOT NULL, vendor_advisory_id varchar(64) NOT NULL,
      cves text[] NOT NULL, evidence jsonb NOT NULL,
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      status text NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN','CANCELLED')),
      attempts integer NOT NULL DEFAULT 0, batch_id uuid, lease_until timestamptz,
      next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz,
      UNIQUE (principal_id,vendor,vendor_advisory_id)
    );
    CREATE INDEX personal_advisory_pending ON public.personal_advisory_jobs(next_attempt_at)
      WHERE status='PENDING';
    CREATE TABLE public.personal_advisory_tokens (
      digest text PRIMARY KEY CHECK(length(digest)=64), principal_id uuid NOT NULL,
      verified_at timestamptz NOT NULL, expires_at timestamptz NOT NULL
    );
    CREATE INDEX personal_advisory_token_principal ON public.personal_advisory_tokens(principal_id);
    REVOKE ALL ON TABLE public.personal_advisory_subscriptions,public.personal_advisory_jobs,
      public.personal_advisory_tokens FROM PUBLIC;
    """)
    op.execute("""
    CREATE FUNCTION public.personal_advisory_recipient(person uuid)
      RETURNS TABLE(address text,verified_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT v.verified_email::text,v.verified_at
      FROM public.managed_local_accounts a JOIN public.local_recovery_addresses v USING(principal_id)
      WHERE a.principal_id=person AND a.blocked_at IS NULL AND a.removed_at IS NULL
        AND a.temporary_until IS NULL AND v.verified_email IS NOT NULL AND v.verified_at IS NOT NULL
        AND (a.roles && ARRAY['operator','technician','viewer']::varchar[] OR EXISTS (
          SELECT 1 FROM public.managed_local_roles r WHERE r.id=ANY(a.roles) AND
            r.permissions && ARRAY['advisories_read','advisories_write','reports_export',
                                   'legacy_viewer_read','edit_devices']::varchar[]
        ))
      UNION ALL
      SELECT v.email::text,v.verified_at FROM public.bootstrap_local_credential b
      JOIN public.bootstrap_recovery_address v USING(principal_id)
      JOIN public.msp_grants g USING(principal_id)
      WHERE b.principal_id=person AND b.state='ACTIVE' AND g.role='admin' AND v.verified_at IS NOT NULL
    $$;
    CREATE FUNCTION public.personal_advisory_status(person uuid)
      RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT jsonb_build_object(
        'available',r.address IS NOT NULL,
        'reason',CASE WHEN r.address IS NULL THEN 'VERIFY_EMAIL'
                       WHEN s.enabled AND s.verified_at IS DISTINCT FROM r.verified_at THEN 'ADDRESS_CHANGED'
                       ELSE NULL END,
        'email_masked',CASE WHEN r.address IS NOT NULL THEN
          left(split_part(r.address,'@',1),1)||'•••@'||split_part(r.address,'@',2) ELSE NULL END,
        'enabled',COALESCE(s.enabled AND s.verified_at=r.verified_at,false),
        'vendors',COALESCE(to_jsonb(s.vendors),'[]'::jsonb),
        'last_result',(SELECT jsonb_build_object('status',j.status,'created_at',j.created_at,
                        'completed_at',j.completed_at) FROM public.personal_advisory_jobs j
                       WHERE j.principal_id=person ORDER BY j.created_at DESC LIMIT 1))
      FROM (SELECT person AS id) p
      LEFT JOIN public.personal_advisory_recipient(person) r ON true
      LEFT JOIN public.personal_advisory_subscriptions s ON s.principal_id=p.id
    $$;
    CREATE FUNCTION public.configure_personal_advisory_subscription(
      person uuid,turn_on boolean,choices text[])
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE stamp timestamptz;
    BEGIN
      IF choices IS NULL OR NOT choices <@ ARRAY['fortinet','cisco','microsoft']::text[]
         OR cardinality(choices)>3 OR (turn_on AND cardinality(choices)=0) THEN RETURN false; END IF;
      SELECT r.verified_at INTO stamp FROM public.personal_advisory_recipient(person) r;
      IF turn_on AND stamp IS NULL THEN RETURN false; END IF;
      INSERT INTO public.personal_advisory_subscriptions AS s
        (principal_id,generation,verified_at,enabled,vendors)
        VALUES(person,gen_random_uuid(),stamp,turn_on,choices)
        ON CONFLICT(principal_id) DO UPDATE SET generation=EXCLUDED.generation,
          verified_at=EXCLUDED.verified_at,enabled=EXCLUDED.enabled,vendors=EXCLUDED.vendors,
          enabled_at=clock_timestamp(),next_digest_at=clock_timestamp()
        WHERE s.enabled IS DISTINCT FROM EXCLUDED.enabled OR s.vendors IS DISTINCT FROM EXCLUDED.vendors
           OR s.verified_at IS DISTINCT FROM EXCLUDED.verified_at;
      UPDATE public.personal_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
      WHERE j.principal_id=person AND j.status='PENDING' AND NOT EXISTS (
        SELECT 1 FROM public.personal_advisory_subscriptions s
        WHERE s.principal_id=person AND s.enabled AND s.generation=j.generation
      );
      RETURN true;
    END;
    $$;
    CREATE FUNCTION public.personal_advisory_candidates()
      RETURNS TABLE(vendor text,advisory_id text,first_seen_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT p.vendor::text,p.vendor_advisory_id::text,p.first_seen_at
      FROM public.advisory_live_publications p
      WHERE p.first_seen_at>=clock_timestamp()-interval '7 days'
        AND EXISTS (
          SELECT 1 FROM public.notification_outbox o
          JOIN public.findings f USING (tenant_id,asset_id,vendor,vendor_advisory_id)
          JOIN public.assets a ON a.tenant_id=f.tenant_id AND a.id=f.asset_id
          JOIN public.audit_events ae ON ae.tenant_id=a.tenant_id AND ae.object_id=a.id
          WHERE o.vendor=p.vendor AND o.vendor_advisory_id=p.vendor_advisory_id
            AND o.event_type='NEW_AFFECTED' AND o.created_at>=p.first_seen_at
            AND ae.action='ASSET_CREATED' AND ae.created_at<=p.first_seen_at
            AND f.match_state='AFFECTED' AND a.retired_at IS NULL
        )
        AND EXISTS(SELECT 1 FROM public.personal_advisory_subscriptions s
          JOIN LATERAL public.personal_advisory_recipient(s.principal_id) r ON r.verified_at=s.verified_at
          WHERE s.enabled AND p.vendor=ANY(s.vendors) AND p.first_seen_at>=s.enabled_at
            AND (CASE WHEN p.published_at IS NOT NULL THEN p.published_at>=s.enabled_at
                      ELSE p.published_date >= (s.enabled_at AT TIME ZONE 'UTC')::date END)
            AND NOT EXISTS(SELECT 1 FROM public.personal_advisory_jobs j
              WHERE j.principal_id=s.principal_id AND j.vendor=p.vendor
                AND j.vendor_advisory_id=p.vendor_advisory_id)
        )
      ORDER BY p.first_seen_at DESC,p.vendor,p.vendor_advisory_id LIMIT 20
    $$;
    -- The evidence snapshot is prepared through the ordinary evaluator read path.
    -- Revalidate every recorded matching asset at claim; never disclose tenant IDs.
    CREATE FUNCTION public.personal_advisory_evidence_valid(
      vendor_name text,advisory_name text,snapshot jsonb)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT jsonb_array_length(snapshot)>0 AND NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(snapshot) g CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
        WHERE NOT EXISTS (
          SELECT 1 FROM public.findings f
          JOIN public.assets a ON a.tenant_id=f.tenant_id AND a.id=f.asset_id
          JOIN public.sites st ON st.tenant_id=a.tenant_id AND st.id=a.site_id
          JOIN public.tenants t ON t.id=a.tenant_id
          WHERE f.tenant_id=(g->>'tenant')::uuid AND f.asset_id=(i->>'asset')::uuid
            AND f.vendor=vendor_name AND f.vendor_advisory_id=advisory_name AND f.match_state='AFFECTED'
            AND f.latest_revision_sha256=i->>'revision'
            AND f.latest_asset_fingerprint=i->>'fingerprint'
            AND a.retired_at IS NULL AND st.retired_at IS NULL
            AND t.retired_at IS NULL AND t.deleted_at IS NULL
            AND encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex')=i->>'asset_snapshot'
            AND (i->>'expires')::timestamptz>clock_timestamp()
            AND f.latest_revision_sha256=(
              SELECT ar.content_sha256 FROM public.advisory_revisions ar
              WHERE ar.vendor=f.vendor AND ar.vendor_advisory_id=f.vendor_advisory_id
              ORDER BY (CASE WHEN ar.vendor='fortinet' AND
                (ar.issues @> '["CSAF has no vulnerabilities array; applicability is unknown"]'::jsonb OR
                 ar.issues @> '["CSAF has an empty vulnerabilities array; applicability is unknown"]'::jsonb)
                 THEN 0 ELSE 1 END) DESC,ar.imported_at DESC,ar.content_sha256 DESC LIMIT 1
            )
            AND COALESCE(i->>'work_id','')=COALESCE((
              SELECT w.id::text FROM public.workflow_events w
              WHERE w.tenant_id=f.tenant_id AND w.asset_id=f.asset_id AND w.vendor=f.vendor
                AND w.vendor_advisory_id=f.vendor_advisory_id
              ORDER BY w.created_at DESC,w.id DESC LIMIT 1
            ),'')
            AND (f.vendor<>'microsoft' OR NOT EXISTS (
              SELECT 1 FROM public.ingestion_runs ir WHERE ir.source='MSRC'
                AND ir.completed_at>(i->>'checked_at')::timestamptz
            ))
        )
      )
    $$;
    CREATE FUNCTION public.enqueue_personal_advisory(
      vendor_name text,advisory_name text,ids text[],snapshot jsonb)
      RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE added integer;
    BEGIN
      IF cardinality(ids)=0 OR EXISTS (SELECT 1 FROM unnest(ids) i WHERE i !~ '^CVE-[0-9]{4}-[0-9]{4,}$')
         OR jsonb_array_length(snapshot)=0 OR NOT public.personal_advisory_evidence_valid(
        vendor_name,advisory_name,snapshot) THEN RETURN 0; END IF;
      -- A device must have existed before the first live publication observation.
      IF NOT EXISTS (
        SELECT 1 FROM public.advisory_live_publications p
        CROSS JOIN LATERAL jsonb_array_elements(snapshot) g
        CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
        JOIN public.audit_events a ON a.tenant_id=(g->>'tenant')::uuid
          AND a.object_id=(i->>'asset')::uuid AND a.action='ASSET_CREATED'
        JOIN public.notification_outbox o ON o.tenant_id=a.tenant_id AND o.asset_id=a.object_id
        WHERE p.vendor=vendor_name AND p.vendor_advisory_id=advisory_name
          AND a.created_at<=p.first_seen_at AND o.vendor=p.vendor
          AND o.vendor_advisory_id=p.vendor_advisory_id
          AND o.event_type='NEW_AFFECTED' AND o.created_at>=p.first_seen_at
      ) THEN RETURN 0; END IF;
      INSERT INTO public.personal_advisory_jobs
        (id,principal_id,generation,vendor,vendor_advisory_id,cves,evidence)
        SELECT gen_random_uuid(),s.principal_id,s.generation,p.vendor,p.vendor_advisory_id,ids,snapshot
        FROM public.advisory_live_publications p CROSS JOIN public.personal_advisory_subscriptions s
        JOIN LATERAL public.personal_advisory_recipient(s.principal_id) r ON r.verified_at=s.verified_at
        WHERE p.vendor=vendor_name AND p.vendor_advisory_id=advisory_name
          AND p.first_seen_at>=clock_timestamp()-interval '7 days'
          AND s.enabled AND p.vendor=ANY(s.vendors) AND p.first_seen_at>=s.enabled_at
          AND (CASE WHEN p.published_at IS NOT NULL THEN p.published_at>=s.enabled_at
                    ELSE p.published_date >= (s.enabled_at AT TIME ZONE 'UTC')::date END)
        ON CONFLICT(principal_id,vendor,vendor_advisory_id) DO NOTHING;
      GET DIAGNOSTICS added=ROW_COUNT;
      RETURN added;
    END;
    $$;
    CREATE FUNCTION public.claim_personal_advisory(token_digest text)
      RETURNS TABLE(batch_id uuid,principal_id uuid,address text,advisories jsonb)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE job public.personal_advisory_jobs%ROWTYPE;
            selected_batch uuid;
            recipient text;
            stamp timestamptz;
            next_digest timestamptz;
    BEGIN
      UPDATE public.personal_advisory_jobs j SET status='UNCERTAIN',completed_at=clock_timestamp()
        WHERE j.status='RUNNING' AND j.lease_until<=clock_timestamp();
      SELECT j.* INTO job FROM public.personal_advisory_jobs j
        JOIN public.personal_advisory_subscriptions s ON s.principal_id=j.principal_id
        WHERE j.status='PENDING' AND j.next_attempt_at<=clock_timestamp()
          AND (j.batch_id IS NOT NULL OR s.next_digest_at<=clock_timestamp())
        ORDER BY j.next_attempt_at,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      SELECT r.address,r.verified_at,s.next_digest_at INTO recipient,stamp,next_digest
        FROM public.personal_advisory_subscriptions s
        JOIN LATERAL public.personal_advisory_recipient(s.principal_id) r ON r.verified_at=s.verified_at
        WHERE s.principal_id=job.principal_id AND s.generation=job.generation AND s.enabled
        FOR UPDATE OF s;
      IF NOT FOUND THEN
        UPDATE public.personal_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
          WHERE j.principal_id=job.principal_id AND j.generation=job.generation AND j.status='PENDING';
        RETURN;
      END IF;
      IF job.batch_id IS NULL AND next_digest>clock_timestamp() THEN RETURN; END IF;
      selected_batch=COALESCE(job.batch_id,job.id);
      IF job.batch_id IS NULL THEN
        UPDATE public.personal_advisory_jobs j SET batch_id=selected_batch
          WHERE j.id IN (SELECT q.id FROM public.personal_advisory_jobs q
            WHERE q.principal_id=job.principal_id AND q.generation=job.generation
              AND q.status='PENDING' AND q.batch_id IS NULL AND q.next_attempt_at<=clock_timestamp()
            ORDER BY q.next_attempt_at,q.id LIMIT 10 FOR UPDATE SKIP LOCKED);
        UPDATE public.personal_advisory_subscriptions s
        SET next_digest_at=clock_timestamp()+interval '15 minutes'
          WHERE s.principal_id=job.principal_id;
      END IF;
      UPDATE public.personal_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE j.batch_id=selected_batch AND j.status='PENDING'
          AND (j.created_at<clock_timestamp()-interval '7 days'
               OR NOT public.personal_advisory_evidence_valid(j.vendor,j.vendor_advisory_id,j.evidence));
      IF NOT EXISTS(SELECT 1 FROM public.personal_advisory_jobs j
                    WHERE j.batch_id=selected_batch AND j.status='PENDING') THEN RETURN; END IF;
      UPDATE public.personal_advisory_jobs j SET status='RUNNING',attempts=j.attempts+1,
        lease_until=clock_timestamp()+interval '60 seconds'
        WHERE j.batch_id=selected_batch AND j.status='PENDING';
      DELETE FROM public.personal_advisory_tokens x
        WHERE x.principal_id=job.principal_id AND x.expires_at<=clock_timestamp();
      INSERT INTO public.personal_advisory_tokens(digest,principal_id,verified_at,expires_at)
        VALUES(token_digest,job.principal_id,stamp,clock_timestamp()+interval '90 days');
      RETURN QUERY SELECT selected_batch,job.principal_id,recipient,
        jsonb_agg(jsonb_build_object('vendor',j.vendor,'id',j.vendor_advisory_id,'cves',j.cves,
          'customers',(SELECT count(DISTINCT g->>'tenant') FROM jsonb_array_elements(j.evidence) g),
          'devices',(SELECT count(DISTINCT (g->>'tenant',i->>'asset'))
                     FROM jsonb_array_elements(j.evidence) g
                     CROSS JOIN LATERAL jsonb_array_elements(g->'items') i),
          'assessed_at',j.created_at) ORDER BY j.vendor,j.vendor_advisory_id)
        FROM public.personal_advisory_jobs j WHERE j.batch_id=selected_batch AND j.status='RUNNING';
    END;
    $$;
    CREATE FUNCTION public.finish_personal_advisory(selected_batch uuid,result text)
      RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.personal_advisory_jobs j SET
        status=CASE WHEN result='TEMPORARY' AND j.attempts<3 THEN 'PENDING'
                    WHEN result='TEMPORARY' THEN 'FAILED' ELSE result END,
        next_attempt_at=clock_timestamp()+CASE WHEN j.attempts=1 THEN interval '30 seconds'
                            ELSE interval '120 seconds' END,
        completed_at=CASE WHEN result='TEMPORARY' AND j.attempts<3 THEN NULL ELSE clock_timestamp() END,
        lease_until=NULL
      WHERE j.batch_id=selected_batch AND j.status='RUNNING'
        AND result IN ('ACCEPTED','FAILED','UNCERTAIN','TEMPORARY')
    $$;
    CREATE FUNCTION public.unsubscribe_personal_advisory(token_digest text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE proof public.personal_advisory_tokens%ROWTYPE;
    BEGIN
      SELECT x.* INTO proof FROM public.personal_advisory_tokens x WHERE x.digest=token_digest
        AND x.expires_at>clock_timestamp();
      IF NOT FOUND THEN RETURN false; END IF;
      PERFORM 1 FROM public.personal_advisory_subscriptions s
        WHERE s.principal_id=proof.principal_id AND s.verified_at=proof.verified_at FOR UPDATE OF s;
      IF NOT FOUND THEN RETURN false; END IF;
      DELETE FROM public.personal_advisory_tokens x WHERE x.digest=token_digest
        AND x.principal_id=proof.principal_id AND x.expires_at>clock_timestamp();
      IF NOT FOUND THEN RETURN false; END IF;
      UPDATE public.personal_advisory_subscriptions s SET enabled=false,generation=gen_random_uuid()
        WHERE s.principal_id=proof.principal_id;
      DELETE FROM public.personal_advisory_tokens x WHERE x.principal_id=proof.principal_id;
      UPDATE public.personal_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE j.principal_id=proof.principal_id AND j.status='PENDING';
      RETURN true;
    END;
    $$;
    REVOKE ALL ON FUNCTION public.personal_advisory_recipient(uuid) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.personal_advisory_status(uuid) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.configure_personal_advisory_subscription(uuid,boolean,text[]) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.personal_advisory_candidates() FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.personal_advisory_evidence_valid(text,text,jsonb) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.enqueue_personal_advisory(text,text,text[],jsonb) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.claim_personal_advisory(text) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.finish_personal_advisory(uuid,text) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.unsubscribe_personal_advisory(text) FROM PUBLIC;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
