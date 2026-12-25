"""External customer contact consent and delivery on the isolated SMTP queue."""

from alembic import op

revision = "0087_external_contacts"
down_revision = "0086_finding_alerts"
branch_labels = None
depends_on = None

TABLES = ("external_notification_contacts", "external_notification_tokens")


def upgrade() -> None:
    op.execute("""
    CREATE TABLE public.external_notification_contacts (
      tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
      id uuid NOT NULL, name varchar(120) NOT NULL, role varchar(80) NOT NULL DEFAULT '',
      email varchar(254) NOT NULL, generation uuid NOT NULL, address_version uuid NOT NULL,
      verified_at timestamptz, enabled boolean NOT NULL DEFAULT false,
      critical boolean NOT NULL DEFAULT true, kev boolean NOT NULL DEFAULT true,
      enabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      next_digest_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      verification_status text NOT NULL DEFAULT 'NOT_REQUESTED'
        CHECK (verification_status IN ('NOT_REQUESTED','PENDING','RUNNING','ACCEPTED','FAILED',
                                      'UNCERTAIN','CANCELLED','VERIFIED')),
      verification_job uuid, verification_requested_at timestamptz, verification_lease_until timestamptz,
      PRIMARY KEY (tenant_id,id), CHECK (critical OR kev), CHECK (NOT enabled OR verified_at IS NOT NULL)
    );
    CREATE UNIQUE INDEX uq_external_contact_mail
      ON public.external_notification_contacts(tenant_id,lower(email));
    CREATE TABLE public.external_notification_tokens (
      tenant_id uuid NOT NULL, contact_id uuid NOT NULL, digest text PRIMARY KEY,
      purpose text NOT NULL CHECK (purpose IN ('verify','unsubscribe')),
      address_version uuid NOT NULL, expires_at timestamptz NOT NULL,
      FOREIGN KEY (tenant_id,contact_id) REFERENCES public.external_notification_contacts(tenant_id,id)
        ON DELETE CASCADE, CHECK (length(digest)=64)
    );
    ALTER TABLE public.finding_alert_jobs ADD COLUMN contact_id uuid;
    CREATE INDEX external_alert_jobs_contact ON public.finding_alert_jobs(tenant_id,contact_id,created_at)
      WHERE contact_id IS NOT NULL;
    DO $$
    DECLARE expression text;
    BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action CHECK ((%s) OR '
                    'action IN (%L,%L,%L,%L,%L,%L))', expression,
                    'NOTIFICATION_CONTACT_CREATED','NOTIFICATION_CONTACT_CHANGED',
                    'NOTIFICATION_CONTACT_REMOVED','NOTIFICATION_CONTACT_VERIFY_REQUESTED',
                    'NOTIFICATION_CONTACT_VERIFIED','NOTIFICATION_CONTACT_UNSUBSCRIBED');
    END
    $$;
    """)
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY alert_tenant ON public.{table} USING "
            "(tenant_id = NULLIF(current_setting('fortiwatch.tenant_id',true),'')::uuid)"
        )
    op.execute("""
    CREATE FUNCTION public.finding_alert_evidence_invalid(job public.finding_alert_jobs)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT EXISTS (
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
      );
    $$;
    CREATE OR REPLACE FUNCTION public.claim_finding_alert()
      RETURNS TABLE(tenant_id uuid,id uuid,address text,items jsonb,customer text)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE job public.finding_alert_jobs%ROWTYPE;
    BEGIN
      UPDATE public.finding_alert_jobs j SET status='UNCERTAIN',completed_at=clock_timestamp()
        WHERE j.contact_id IS NULL AND j.status='RUNNING' AND j.lease_until<=clock_timestamp();
      SELECT j.* INTO job FROM public.finding_alert_jobs j
        WHERE j.contact_id IS NULL AND j.status='PENDING' AND j.next_attempt_at<=clock_timestamp()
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
      ) OR public.finding_alert_evidence_invalid(job) THEN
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
    CREATE FUNCTION public.claim_external_finding_alert(token_digest text)
      RETURNS TABLE(tenant_id uuid,id uuid,address text,items jsonb,customer text)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE job public.finding_alert_jobs%ROWTYPE;
    BEGIN
      UPDATE public.finding_alert_jobs j SET status='UNCERTAIN',completed_at=clock_timestamp()
        WHERE j.contact_id IS NOT NULL AND j.status='RUNNING' AND j.lease_until<=clock_timestamp();
      SELECT j.* INTO job FROM public.finding_alert_jobs j
        WHERE j.contact_id IS NOT NULL AND j.status='PENDING' AND j.next_attempt_at<=clock_timestamp()
        ORDER BY j.next_attempt_at,j.id LIMIT 1 FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      -- Recheck the exact selected address, authority, customer, finding, asset
      -- and evidence snapshots. Any intervening change cancels the digest.
      IF job.created_at < clock_timestamp()-interval '10 minutes' OR NOT EXISTS (
        SELECT 1 FROM public.external_notification_contacts c
        JOIN public.tenants t ON t.id=c.tenant_id
        WHERE c.tenant_id=job.tenant_id AND c.id=job.contact_id AND c.generation=job.generation
          AND c.enabled AND c.verified_at IS NOT NULL
          AND t.deleted_at IS NULL AND t.retired_at IS NULL
      ) OR public.finding_alert_evidence_invalid(job) THEN
        UPDATE public.finding_alert_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
          WHERE j.tenant_id=job.tenant_id AND j.id=job.id;
        RETURN;
      END IF;
      UPDATE public.finding_alert_jobs j SET status='RUNNING',attempts=j.attempts+1,
        lease_until=clock_timestamp()+interval '60 seconds'
        WHERE j.tenant_id=job.tenant_id AND j.id=job.id;
      DELETE FROM public.external_notification_tokens x WHERE x.expires_at<=clock_timestamp()
        AND x.tenant_id=job.tenant_id AND x.contact_id=job.contact_id;
      INSERT INTO public.external_notification_tokens
        (tenant_id,contact_id,digest,purpose,address_version,expires_at)
        SELECT c.tenant_id,c.id,token_digest,'unsubscribe',c.address_version,
               clock_timestamp()+interval '90 days'
        FROM public.external_notification_contacts c
        WHERE c.tenant_id=job.tenant_id AND c.id=job.contact_id AND c.generation=job.generation
          AND c.enabled AND c.verified_at IS NOT NULL;
      RETURN QUERY SELECT job.tenant_id,job.id,c.email::text,job.items,t.name::text
        FROM public.external_notification_contacts c JOIN public.tenants t ON t.id=c.tenant_id
        WHERE c.tenant_id=job.tenant_id AND c.id=job.contact_id AND c.generation=job.generation
          AND c.enabled AND c.verified_at IS NOT NULL;
    END;
    $$;

    CREATE FUNCTION public.claim_external_verification(token_digest text)
      RETURNS TABLE(tenant_id uuid,contact_id uuid,job_id uuid,address text)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE contact public.external_notification_contacts%ROWTYPE;
    BEGIN
      UPDATE public.external_notification_contacts c SET verification_status='UNCERTAIN'
        WHERE c.verification_status='RUNNING' AND c.verification_lease_until<=clock_timestamp();
      UPDATE public.external_notification_contacts c SET verification_status='CANCELLED'
        WHERE c.verification_status='PENDING'
          AND c.verification_requested_at<clock_timestamp()-interval '10 minutes';
      SELECT c.* INTO contact FROM public.external_notification_contacts c
        JOIN public.tenants t ON t.id=c.tenant_id
        WHERE c.verification_status='PENDING' AND c.verified_at IS NULL AND NOT c.enabled
          AND t.retired_at IS NULL AND t.deleted_at IS NULL
        ORDER BY c.verification_requested_at,c.id LIMIT 1 FOR UPDATE OF c SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      DELETE FROM public.external_notification_tokens x WHERE x.tenant_id=contact.tenant_id
        AND x.contact_id=contact.id AND x.purpose='verify';
      INSERT INTO public.external_notification_tokens
        (tenant_id,contact_id,digest,purpose,address_version,expires_at)
        VALUES(contact.tenant_id,contact.id,token_digest,'verify',contact.address_version,
               clock_timestamp()+interval '24 hours');
      UPDATE public.external_notification_contacts c SET verification_status='RUNNING',
        verification_lease_until=clock_timestamp()+interval '60 seconds'
        WHERE c.tenant_id=contact.tenant_id AND c.id=contact.id;
      RETURN QUERY SELECT contact.tenant_id,contact.id,contact.verification_job,contact.email::text;
    END;
    $$;
    CREATE FUNCTION public.finish_external_verification(
      customer_id uuid,contact_id uuid,job_id uuid,result text)
      RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.external_notification_contacts c
      SET verification_status=result,verification_lease_until=NULL
      WHERE c.tenant_id=customer_id AND c.id=contact_id AND c.verification_job=job_id
        AND c.verification_status='RUNNING' AND result IN ('ACCEPTED','FAILED','UNCERTAIN')
    $$;
    CREATE FUNCTION public.redeem_external_notification_token(token_digest text, token_purpose text)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE proof public.external_notification_tokens%ROWTYPE;
            contact public.external_notification_contacts%ROWTYPE;
    BEGIN
      SELECT x.* INTO proof FROM public.external_notification_tokens x
        WHERE x.digest=token_digest AND x.purpose=token_purpose AND x.expires_at>clock_timestamp();
      IF NOT FOUND THEN RETURN false; END IF;
      SELECT c.* INTO contact FROM public.external_notification_contacts c
        JOIN public.tenants t ON t.id=c.tenant_id
        WHERE c.tenant_id=proof.tenant_id AND c.id=proof.contact_id
          AND c.address_version=proof.address_version
          AND t.retired_at IS NULL AND t.deleted_at IS NULL FOR UPDATE OF c;
      IF NOT FOUND THEN RETURN false; END IF;
      SELECT x.* INTO proof FROM public.external_notification_tokens x
        WHERE x.digest=token_digest AND x.purpose=token_purpose AND x.expires_at>clock_timestamp()
          AND x.tenant_id=contact.tenant_id AND x.contact_id=contact.id
          AND x.address_version=contact.address_version FOR UPDATE;
      IF NOT FOUND THEN RETURN false; END IF;
      IF token_purpose='verify' THEN
        IF contact.verified_at IS NOT NULL OR
          contact.verification_status NOT IN ('RUNNING','ACCEPTED','UNCERTAIN')
          THEN RETURN false; END IF;
        UPDATE public.external_notification_contacts c SET verified_at=clock_timestamp(),
          verification_status='VERIFIED',verification_lease_until=NULL
          WHERE c.tenant_id=contact.tenant_id AND c.id=contact.id;
      ELSIF token_purpose='unsubscribe' THEN
        UPDATE public.external_notification_contacts c SET enabled=false,verified_at=NULL,
          generation=gen_random_uuid(),address_version=gen_random_uuid(),verification_status='CANCELLED',
          verification_job=NULL,verification_lease_until=NULL
          WHERE c.tenant_id=contact.tenant_id AND c.id=contact.id;
        UPDATE public.finding_alert_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
          WHERE j.tenant_id=contact.tenant_id AND j.contact_id=contact.id AND j.status='PENDING';
      ELSE RETURN false;
      END IF;
      DELETE FROM public.external_notification_tokens x WHERE x.tenant_id=contact.tenant_id
        AND x.contact_id=contact.id AND (token_purpose='unsubscribe' OR x.purpose='verify');
      INSERT INTO public.audit_events(tenant_id,id,actor_id,action,object_id)
        VALUES(contact.tenant_id,gen_random_uuid(),contact.id,
          CASE WHEN token_purpose='verify' THEN 'NOTIFICATION_CONTACT_VERIFIED'
               ELSE 'NOTIFICATION_CONTACT_UNSUBSCRIBED' END,contact.id);
      RETURN true;
    END;
    $$;
    REVOKE ALL ON FUNCTION public.finding_alert_evidence_invalid(public.finding_alert_jobs) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.claim_external_finding_alert(text) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.claim_external_verification(text) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.finish_external_verification(uuid,uuid,uuid,text) FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.redeem_external_notification_token(text,text) FROM PUBLIC;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
