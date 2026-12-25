"""Opt-in, customer-scoped digest queue with isolated SMTP claim and finish."""

from alembic import op

revision = "0086_finding_alerts"
down_revision = "0085_cisco_family_scope"
branch_labels = None
depends_on = None

TABLES = ("finding_alert_subscriptions", "finding_alert_seen", "finding_alert_jobs")


def upgrade() -> None:
    # Extend the installed check, preserving earlier allowed audit events.
    op.execute("""
    DO $$
    DECLARE expression text;
    BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
                     'CHECK ((%s) OR action=%L)',
                     expression,'NOTIFICATION_SETTINGS_CHANGED');
    END
    $$;
    """)
    op.execute("""
    CREATE TABLE public.finding_alert_subscriptions (
      tenant_id uuid PRIMARY KEY REFERENCES public.tenants(id) ON DELETE CASCADE,
      generation uuid NOT NULL, recipient_id uuid NOT NULL, verified_at timestamptz NOT NULL,
      enabled boolean NOT NULL, critical boolean NOT NULL, kev boolean NOT NULL,
      enabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      next_digest_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      CHECK (critical OR kev)
    );
    CREATE TABLE public.finding_alert_seen (
      tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
      identity text NOT NULL, PRIMARY KEY (tenant_id, identity)
    );
    CREATE TABLE public.finding_alert_jobs (
      tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
      id uuid NOT NULL, generation uuid NOT NULL, items jsonb NOT NULL,
      status text NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN','CANCELLED')),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      lease_until timestamptz, completed_at timestamptz,
      attempts integer NOT NULL DEFAULT 0,
      PRIMARY KEY (tenant_id,id),
      CHECK (jsonb_array_length(items) BETWEEN 1 AND 25)
    );
    CREATE INDEX finding_alert_jobs_pending ON public.finding_alert_jobs(next_attempt_at)
      WHERE status = 'PENDING';
    """)
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY alert_tenant ON public.{table} USING "
            "(tenant_id = NULLIF(current_setting('fortiwatch.tenant_id',true),'')::uuid)"
        )
    op.execute("""
    CREATE FUNCTION public.finding_alert_recipients()
      RETURNS TABLE(principal_id uuid, name text, verified_at timestamptz, address text)
      LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT a.principal_id, a.username::text, v.verified_at, v.verified_email::text
      FROM public.managed_local_accounts a
      JOIN public.local_recovery_addresses v USING (principal_id)
      WHERE a.blocked_at IS NULL AND a.removed_at IS NULL AND a.temporary_until IS NULL
        AND a.roles && ARRAY['operator','technician']::varchar[]
        AND v.verified_at IS NOT NULL AND v.verified_email IS NOT NULL
      UNION ALL
      SELECT b.principal_id, 'operator'::text, v.verified_at, v.email::text
      FROM public.bootstrap_local_credential b
      JOIN public.bootstrap_recovery_address v USING (principal_id)
      JOIN public.msp_grants g USING (principal_id)
      WHERE b.state='ACTIVE' AND g.role='admin' AND v.verified_at IS NOT NULL
    $$;
    CREATE FUNCTION public.finding_alert_options()
      RETURNS TABLE(principal_id uuid, name text, verified_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT r.principal_id,r.name,r.verified_at FROM public.finding_alert_recipients() r
      ORDER BY r.name,r.principal_id
    $$;
    CREATE FUNCTION public.claim_finding_alert()
      RETURNS TABLE(tenant_id uuid,id uuid,address text,items jsonb,customer text)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE job public.finding_alert_jobs%ROWTYPE;
    BEGIN
      UPDATE public.finding_alert_jobs j SET status='UNCERTAIN',completed_at=clock_timestamp()
        WHERE j.status='RUNNING' AND j.lease_until<=clock_timestamp();
      SELECT j.* INTO job FROM public.finding_alert_jobs j
        WHERE j.status='PENDING' AND j.next_attempt_at<=clock_timestamp()
        ORDER BY j.next_attempt_at,j.id LIMIT 1 FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      -- Recheck the exact selected address, authority, customer, finding, asset
      -- and evidence snapshots. Any intervening change cancels the digest.
      IF job.created_at < clock_timestamp()-interval '10 minutes' OR NOT EXISTS (
        SELECT 1 FROM public.finding_alert_subscriptions s
        JOIN public.tenants t ON t.id=s.tenant_id
        JOIN public.finding_alert_recipients() r
          ON r.principal_id=s.recipient_id AND r.verified_at=s.verified_at
        WHERE s.tenant_id=job.tenant_id AND s.generation=job.generation AND s.enabled
          AND t.deleted_at IS NULL AND t.retired_at IS NULL
      ) OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(job.items) i
        WHERE NOT EXISTS (
          SELECT 1 FROM public.notification_outbox o
          JOIN public.findings f USING (tenant_id,asset_id,vendor,vendor_advisory_id)
          JOIN public.assets a ON a.tenant_id=f.tenant_id AND a.id=f.asset_id
          JOIN public.sites st ON st.tenant_id=a.tenant_id AND st.id=a.site_id
          WHERE o.tenant_id=job.tenant_id AND o.id=(i->>'event')::uuid
            AND o.event_type='NEW_AFFECTED' AND f.match_state='AFFECTED'
            AND f.latest_revision_sha256=o.revision_sha256
            AND f.latest_asset_fingerprint=o.asset_fingerprint
            AND a.retired_at IS NULL AND st.retired_at IS NULL
            AND encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex')=i->>'asset_snapshot'
            AND (i->>'expires')::timestamptz>clock_timestamp()
            AND f.latest_revision_sha256=(
              SELECT ar.content_sha256 FROM public.advisory_revisions ar
              WHERE ar.vendor=f.vendor AND ar.vendor_advisory_id=f.vendor_advisory_id
              ORDER BY (CASE WHEN ar.vendor='fortinet' AND
                (ar.issues @> '["CSAF has no vulnerabilities array; applicability is unknown"]'::jsonb OR
                 ar.issues @> '["CSAF has an empty vulnerabilities array; applicability is unknown"]'::jsonb)
                 THEN 0 ELSE 1 END) DESC,
                ar.imported_at DESC, ar.content_sha256 DESC LIMIT 1
            )
            AND COALESCE(i->>'work_id','')=COALESCE((
              SELECT w.id::text FROM public.workflow_events w
              WHERE w.tenant_id=f.tenant_id AND w.asset_id=f.asset_id AND w.vendor=f.vendor
                AND w.vendor_advisory_id=f.vendor_advisory_id
              ORDER BY w.created_at DESC,w.id DESC LIMIT 1
            ),'')
            AND (NOT (i->>'kev')::boolean OR
              COALESCE(i->>'kev_snapshot','')=COALESCE((
                SELECT k.sha256 FROM public.kev_snapshots k
                ORDER BY k.released_at DESC,k.imported_at DESC,k.sha256 DESC LIMIT 1
              ),''))
            AND (f.vendor<>'microsoft' OR NOT EXISTS (
              SELECT 1 FROM public.ingestion_runs ir WHERE ir.source='MSRC'
                AND ir.completed_at>=job.created_at
            ))
        )
      ) THEN
        UPDATE public.finding_alert_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
          WHERE j.tenant_id=job.tenant_id AND j.id=job.id;
        RETURN;
      END IF;
      UPDATE public.finding_alert_jobs j SET status='RUNNING',attempts=j.attempts+1,
        lease_until=clock_timestamp()+interval '60 seconds'
        WHERE j.tenant_id=job.tenant_id AND j.id=job.id;
      RETURN QUERY SELECT job.tenant_id,job.id,r.address,job.items,t.name::text
        FROM public.finding_alert_subscriptions s
        JOIN public.tenants t ON t.id=s.tenant_id
        JOIN public.finding_alert_recipients() r
          ON r.principal_id=s.recipient_id AND r.verified_at=s.verified_at
        WHERE s.tenant_id=job.tenant_id AND s.enabled AND s.generation=job.generation;
    END;
    $$;
    CREATE FUNCTION public.finish_finding_alert(customer_id uuid,job_id uuid,result text)
      RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog,pg_temp AS $$
      UPDATE public.finding_alert_jobs j
      SET status=CASE WHEN result='TEMPORARY' AND j.attempts<3 THEN 'PENDING'
                      WHEN result='TEMPORARY' THEN 'FAILED' ELSE result END,
          next_attempt_at=clock_timestamp()+CASE WHEN j.attempts=1 THEN interval '30 seconds'
                           ELSE interval '120 seconds' END,
          completed_at=CASE WHEN result='TEMPORARY' AND j.attempts<3 THEN NULL ELSE clock_timestamp() END,
          lease_until=NULL
      WHERE j.tenant_id=customer_id AND j.id=job_id AND j.status='RUNNING'
        AND result IN ('ACCEPTED','FAILED','TEMPORARY','UNCERTAIN')
    $$;
    REVOKE ALL ON FUNCTION public.finding_alert_recipients() FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.finding_alert_options() FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.claim_finding_alert() FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.finish_finding_alert(uuid,uuid,text) FROM PUBLIC;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
