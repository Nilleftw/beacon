"""Private, one-shot report mail with a bounded SMTP worker claim."""
from alembic import op

revision = "0101_report_mail"
down_revision = "0100_personal_ratings"
branch_labels = None
depends_on = None

_ACTIONS = ("REPORT_MAIL_QUEUED", "REPORT_MAIL_ACCEPTED", "REPORT_MAIL_FAILED",
            "REPORT_MAIL_UNCERTAIN", "REPORT_MAIL_CANCELLED")


def upgrade():
    # Keep earlier audit values intact.
    op.execute("""
    DO $$
    DECLARE expression text;
    BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action CHECK ((%s) OR '
       'action IN (''REPORT_MAIL_QUEUED'',''REPORT_MAIL_ACCEPTED'',''REPORT_MAIL_FAILED'','
       '''REPORT_MAIL_UNCERTAIN'',''REPORT_MAIL_CANCELLED''))',expression);
    END $$;
    CREATE TABLE public.report_mail_jobs (
      tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
      id uuid NOT NULL, actor_id uuid NOT NULL, session_hash text,
      scope_ids uuid[] NOT NULL CHECK (cardinality(scope_ids) BETWEEN 1 AND 500),
      kind text NOT NULL CHECK (kind IN ('internal','customer','notification')),
      batch_id uuid,
      customer_id uuid, locale text NOT NULL CHECK (locale IN ('en','sv')),
      vendor text NOT NULL CHECK (vendor IN ('fortinet','cisco','microsoft')),
      advisory_id text NOT NULL CHECK (length(advisory_id) BETWEEN 1 AND 80),
      revision text NOT NULL, snapshot_digest text NOT NULL,
      recipient text, contact_id uuid, contact_version uuid, account_id uuid,
      subject text, plain text, html text,
      status text NOT NULL DEFAULT 'PREVIEW'
        CHECK (status IN ('PREVIEW','PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN','CANCELLED')),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      expires_at timestamptz NOT NULL,
      queued_at timestamptz, next_attempt_at timestamptz, lease_until timestamptz,
      completed_at timestamptz, attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
      PRIMARY KEY(tenant_id,id),
      CHECK ((kind='internal' AND customer_id IS NULL AND contact_id IS NULL AND locale='en') OR
        (kind='customer' AND customer_id IS NOT NULL AND scope_ids=ARRAY[customer_id]
          AND account_id IS NULL) OR
        (kind='notification' AND
          ((customer_id IS NULL AND contact_id IS NULL AND locale='en')
           OR (customer_id IS NOT NULL AND scope_ids=ARRAY[customer_id])))),
      CHECK ((kind='notification')=(batch_id IS NOT NULL)),
      CHECK (NOT (contact_id IS NOT NULL AND account_id IS NOT NULL)),
      CHECK ((contact_id IS NULL) = (contact_version IS NULL)),
      CHECK (octet_length(plain)<=262144 AND octet_length(html)<=262144),
      CHECK (recipient IS NULL OR length(recipient)<=254),
      CHECK (subject IS NULL OR length(subject) BETWEEN 1 AND 160)
    );
    CREATE INDEX report_mail_pending ON public.report_mail_jobs(next_attempt_at) WHERE status='PENDING';
    CREATE INDEX report_mail_batch ON public.report_mail_jobs(tenant_id,batch_id) WHERE batch_id IS NOT NULL;
    CREATE UNIQUE INDEX report_mail_batch_recipient
      ON public.report_mail_jobs(tenant_id,batch_id,lower(recipient))
      WHERE batch_id IS NOT NULL AND recipient IS NOT NULL;
    CREATE INDEX report_mail_actor_rate ON public.report_mail_jobs(actor_id,created_at);
    ALTER TABLE public.report_mail_jobs ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.report_mail_jobs FORCE ROW LEVEL SECURITY;
    CREATE POLICY report_mail_actor_policy ON public.report_mail_jobs
      USING (tenant_id=NULLIF(current_setting('fortiwatch.tenant_id',true),'')::uuid
             AND actor_id=NULLIF(current_setting('fortiwatch.report_mail_actor',true),'')::uuid);
    """)
    op.execute("""
    CREATE FUNCTION public.report_mail_actor_valid(p_actor uuid,p_session text,p_scope uuid[])
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT EXISTS (
        SELECT 1 FROM public.auth_sessions s
        WHERE s.id_hash=p_session AND s.principal_id=p_actor
          AND least(s.expires_at,s.absolute_expires_at)>clock_timestamp()
          AND (
            (s.entra_tenant_id<>'00000000-0000-0000-0000-000000000000'::uuid
              AND s.entra_app_role IN ('admin','analyst')
              AND coalesce(s.entra_role_expires_at,s.expires_at)>clock_timestamp())
            OR
            (s.entra_tenant_id='00000000-0000-0000-0000-000000000000'::uuid
             AND NOT EXISTS (SELECT 1 FROM public.managed_local_accounts a
               WHERE a.principal_id=p_actor AND (a.blocked_at IS NOT NULL OR a.removed_at IS NOT NULL
                 OR a.temporary_until IS NOT NULL))
             AND NOT EXISTS (SELECT 1 FROM public.bootstrap_local_credential b
               WHERE b.principal_id=p_actor AND b.state<>'ACTIVE')
             AND (
               EXISTS (SELECT 1 FROM public.msp_grants g WHERE g.principal_id=p_actor
                 AND g.role IN ('admin','analyst'))
               OR EXISTS (SELECT 1 FROM public.managed_local_accounts a WHERE a.principal_id=p_actor
                 AND (a.roles && ARRAY['operator','technician']::varchar[] OR EXISTS
                   (SELECT 1 FROM public.managed_local_roles r WHERE r.id=ANY(a.roles)
                     AND 'reports_export'=ANY(r.permissions))))
               OR NOT EXISTS (SELECT 1 FROM unnest(p_scope) tid
                 WHERE NOT EXISTS (SELECT 1 FROM public.principal_grants g WHERE g.principal_id=p_actor
                     AND g.tenant_id=tid AND g.role IN ('admin','analyst'))
                   AND NOT EXISTS (SELECT 1 FROM public.tenants t WHERE t.id=tid
                     AND t.pilot_imported_by=p_actor))
             ))
          )
      ) AND cardinality(p_scope)>0
        AND NOT EXISTS (SELECT 1 FROM unnest(p_scope) tid WHERE NOT EXISTS
          (SELECT 1 FROM public.tenants t WHERE t.id=tid AND t.deleted_at IS NULL AND t.retired_at IS NULL));
      $$;
    CREATE FUNCTION public.report_mail_accounts(p_notification boolean)
      RETURNS TABLE(principal_id uuid,name text,verified_at timestamptz,address text)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT * FROM public.finding_alert_recipients()
      UNION ALL
      SELECT a.principal_id,a.username::text,v.verified_at,v.verified_email::text
      FROM public.managed_local_accounts a JOIN public.local_recovery_addresses v USING (principal_id)
      WHERE a.blocked_at IS NULL AND a.removed_at IS NULL AND a.temporary_until IS NULL
        AND NOT a.roles && ARRAY['operator','technician']::varchar[]
        AND (EXISTS (SELECT 1 FROM public.managed_local_roles r
          WHERE r.id=ANY(a.roles) AND 'reports_export'=ANY(r.permissions))
          OR (p_notification AND ('viewer'=ANY(a.roles)
           OR EXISTS (SELECT 1 FROM public.managed_local_roles r WHERE r.id=ANY(a.roles)
             AND r.permissions && ARRAY['advisories_read','advisories_write',
               'legacy_viewer_read']::varchar[]))))
        AND v.verified_at IS NOT NULL AND v.verified_email IS NOT NULL;
      $$;
    CREATE FUNCTION public.report_mail_recipient_valid(j public.report_mail_jobs)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT j.recipient IS NOT NULL AND (
        (j.contact_id IS NULL AND j.account_id IS NULL)
        OR (j.contact_id IS NOT NULL AND EXISTS (SELECT 1 FROM public.external_notification_contacts c
          WHERE c.id=j.contact_id AND c.tenant_id=j.customer_id AND c.verified_at IS NOT NULL
            AND c.address_version=j.contact_version AND c.email=j.recipient))
        OR (j.account_id IS NOT NULL AND EXISTS (SELECT 1
          FROM public.report_mail_accounts(j.kind='notification') r
          WHERE r.principal_id=j.account_id AND r.address=j.recipient))
      );
      $$;
    CREATE FUNCTION public.report_mail_ready(j public.report_mail_jobs)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT j.expires_at>clock_timestamp() AND
        public.report_mail_actor_valid(j.actor_id,j.session_hash,j.scope_ids)
        AND public.report_mail_recipient_valid(j)
        AND j.revision=(
          SELECT ar.content_sha256 FROM public.advisory_revisions ar
          WHERE ar.vendor=j.vendor AND ar.vendor_advisory_id=j.advisory_id
          ORDER BY (CASE WHEN ar.vendor='fortinet' AND
            (ar.issues @> '["CSAF has no vulnerabilities array; applicability is unknown"]'::jsonb OR
             ar.issues @> '["CSAF has an empty vulnerabilities array; applicability is unknown"]'::jsonb)
             THEN 0 ELSE 1 END) DESC,ar.imported_at DESC,ar.content_sha256 DESC LIMIT 1
        );
      $$;
    CREATE FUNCTION public.report_mail_rate(p_actor uuid,p_session text,p_scope uuid[],
      p_send boolean,p_count integer)
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      IF p_count NOT BETWEEN 1 AND 10 OR NOT public.report_mail_actor_valid(p_actor,p_session,p_scope)
        THEN RETURN false; END IF;
      PERFORM pg_advisory_xact_lock(hashtextextended('report-mail:'||p_actor::text,0));
      RETURN CASE WHEN p_send THEN
        (SELECT count(*)+p_count<=10 FROM public.report_mail_jobs j WHERE j.actor_id=p_actor
             AND j.queued_at>clock_timestamp()-interval '1 hour')
      ELSE (SELECT count(*)+p_count<=30 FROM public.report_mail_jobs j WHERE j.actor_id=p_actor
             AND j.created_at>clock_timestamp()-interval '1 hour') END;
    END $$;
    CREATE FUNCTION public.report_mail_account_options(p_actor uuid,p_session text,p_scope uuid[],
      p_notification boolean)
      RETURNS TABLE(id uuid,name text,masked text)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT r.principal_id,r.name,left(r.address,1)||'•••@'||split_part(r.address,'@',2)
        FROM public.report_mail_accounts(p_notification) r
        WHERE public.report_mail_actor_valid(p_actor,p_session,p_scope)
        ORDER BY r.name,r.principal_id LIMIT 100;
      $$;
    CREATE FUNCTION public.report_mail_account_address(p_actor uuid,p_session text,
      p_scope uuid[],p_recipient uuid,p_notification boolean)
      RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT r.address FROM public.report_mail_accounts(p_notification) r WHERE r.principal_id=p_recipient
        AND public.report_mail_actor_valid(p_actor,p_session,p_scope);
      $$;
    CREATE FUNCTION public.report_mail_complete(p_tenant uuid,p_id uuid,p_status text)
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE j public.report_mail_jobs%ROWTYPE;
    BEGIN
      UPDATE public.report_mail_jobs q SET status=p_status,completed_at=clock_timestamp(),
        recipient=NULL,subject=NULL,plain=NULL,html=NULL,session_hash=NULL,lease_until=NULL
      WHERE q.tenant_id=p_tenant AND q.id=p_id RETURNING q.* INTO j;
      IF FOUND AND j.queued_at IS NOT NULL THEN
        INSERT INTO public.audit_events(tenant_id,id,actor_id,action,object_id)
          VALUES(j.tenant_id,gen_random_uuid(),j.actor_id,'REPORT_MAIL_'||p_status,j.id);
      END IF;
    END $$;
    CREATE FUNCTION public.prune_report_mail()
      RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE j public.report_mail_jobs%ROWTYPE;
    BEGIN
      FOR j IN SELECT q.* FROM public.report_mail_jobs q WHERE q.status IN ('PREVIEW','PENDING','RUNNING')
        AND ((q.status='RUNNING' AND q.lease_until<=clock_timestamp())
          OR (q.status<>'RUNNING' AND q.expires_at<=clock_timestamp()))
        ORDER BY q.created_at LIMIT 100 FOR UPDATE SKIP LOCKED LOOP
        PERFORM public.report_mail_complete(j.tenant_id,j.id,
          CASE WHEN j.status='RUNNING' THEN 'UNCERTAIN' ELSE 'CANCELLED' END);
      END LOOP;
      DELETE FROM public.report_mail_jobs q WHERE (q.tenant_id,q.id) IN (
        SELECT tenant_id,id FROM public.report_mail_jobs
        WHERE completed_at<clock_timestamp()-interval '90 days' LIMIT 100);
    END $$;
    CREATE FUNCTION public.claim_report_mail()
      RETURNS TABLE(tenant_id uuid,id uuid,address text,subject text,plain text,html text,attempt integer)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE j public.report_mail_jobs%ROWTYPE;
    BEGIN
      PERFORM public.prune_report_mail();
      SELECT q.* INTO j FROM public.report_mail_jobs q WHERE q.status='PENDING'
        AND q.next_attempt_at<=clock_timestamp() ORDER BY q.next_attempt_at,q.id LIMIT 1
        FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      IF NOT coalesce(public.report_mail_ready(j),false) THEN
        PERFORM public.report_mail_complete(j.tenant_id,j.id,'CANCELLED'); RETURN;
      END IF;
      UPDATE public.report_mail_jobs q SET status='RUNNING',attempts=j.attempts+1,
        lease_until=clock_timestamp()+interval '60 seconds'
        WHERE q.tenant_id=j.tenant_id AND q.id=j.id;
      RETURN QUERY SELECT j.tenant_id,j.id,j.recipient,j.subject,j.plain,j.html,j.attempts+1;
    END $$;
    CREATE FUNCTION public.finish_report_mail(p_tenant uuid,p_id uuid,p_attempt integer,p_result text)
      RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE j public.report_mail_jobs%ROWTYPE;
    BEGIN
      SELECT q.* INTO j FROM public.report_mail_jobs q WHERE q.tenant_id=p_tenant AND q.id=p_id FOR UPDATE;
      IF NOT FOUND OR j.status<>'RUNNING' OR j.attempts<>p_attempt THEN RETURN 'UNCERTAIN'; END IF;
      IF j.lease_until<=clock_timestamp() THEN p_result:='UNCERTAIN'; END IF;
      IF p_result='TEMPORARY' AND j.attempts<3 AND j.expires_at>clock_timestamp()+interval '2 minutes' THEN
        UPDATE public.report_mail_jobs q SET status='PENDING',lease_until=NULL,
          next_attempt_at=clock_timestamp()+CASE WHEN j.attempts=1 THEN interval '30 seconds'
            ELSE interval '2 minutes' END
          WHERE q.tenant_id=j.tenant_id AND q.id=j.id;
        RETURN 'PENDING';
      END IF;
      IF p_result='TEMPORARY' THEN p_result:='FAILED'; END IF;
      IF p_result NOT IN ('ACCEPTED','FAILED','UNCERTAIN') THEN p_result:='UNCERTAIN'; END IF;
      PERFORM public.report_mail_complete(j.tenant_id,j.id,p_result);
      RETURN p_result;
    END $$;
    REVOKE ALL ON FUNCTION public.report_mail_actor_valid(uuid,text,uuid[]),
      public.report_mail_recipient_valid(public.report_mail_jobs), public.report_mail_accounts(boolean),
      public.report_mail_ready(public.report_mail_jobs),
      public.report_mail_rate(uuid,text,uuid[],boolean,integer),
      public.report_mail_account_options(uuid,text,uuid[],boolean),
      public.report_mail_account_address(uuid,text,uuid[],uuid,boolean),
      public.report_mail_complete(uuid,uuid,text),
      public.prune_report_mail(),public.claim_report_mail(),
      public.finish_report_mail(uuid,uuid,integer,text) FROM PUBLIC;
    """)


def downgrade():
    op.execute("""
    DROP FUNCTION public.finish_report_mail(uuid,uuid,integer,text);
    DROP FUNCTION public.claim_report_mail();
    DROP FUNCTION public.prune_report_mail();
    DROP FUNCTION public.report_mail_complete(uuid,uuid,text);
    DROP FUNCTION public.report_mail_account_address(uuid,text,uuid[],uuid,boolean);
    DROP FUNCTION public.report_mail_account_options(uuid,text,uuid[],boolean);
    DROP FUNCTION public.report_mail_rate(uuid,text,uuid[],boolean,integer);
    DROP FUNCTION public.report_mail_ready(public.report_mail_jobs);
    DROP FUNCTION public.report_mail_recipient_valid(public.report_mail_jobs);
    DROP FUNCTION public.report_mail_accounts(boolean);
    DROP FUNCTION public.report_mail_actor_valid(uuid,text,uuid[]);
    DROP TABLE public.report_mail_jobs;
    """)
