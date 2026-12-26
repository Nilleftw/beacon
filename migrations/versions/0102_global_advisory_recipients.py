# ruff: noqa: E501
"""Consented installation-wide or customer-set advisory recipients."""

from alembic import op

revision = "0102_global_recipients"
down_revision = "0101_report_mail"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.execute("""
    CREATE TABLE public.global_advisory_contacts (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email varchar(254) NOT NULL,
      generation uuid NOT NULL DEFAULT gen_random_uuid(),
      consent_version uuid NOT NULL DEFAULT gen_random_uuid(),
      verified_at timestamptz, enabled boolean NOT NULL DEFAULT false,
      scope text NOT NULL CHECK(scope IN ('all','customers')),
      customer_ids uuid[] NOT NULL,
      vendors text[] NOT NULL CHECK(cardinality(vendors) BETWEEN 1 AND 3
        AND vendors <@ ARRAY['fortinet','cisco','microsoft']::text[]),
      critical boolean NOT NULL, high boolean NOT NULL, kev boolean NOT NULL,
      enabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      next_digest_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      verification_status text NOT NULL DEFAULT 'PENDING'
        CHECK(verification_status IN ('PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN',
          'CANCELLED','VERIFIED','UNSUBSCRIBED')),
      verification_job uuid, verification_requested_at timestamptz,
      verification_lease_until timestamptz, removed_at timestamptz,
      CHECK((scope='all' AND cardinality(customer_ids)=0) OR
            (scope='customers' AND cardinality(customer_ids) BETWEEN 1 AND 500)),
      CHECK(NOT enabled OR (verified_at IS NOT NULL AND removed_at IS NULL))
    );
    CREATE UNIQUE INDEX uq_global_advisory_email ON public.global_advisory_contacts(lower(email));
    CREATE TABLE public.global_advisory_tokens (
      digest text PRIMARY KEY CHECK(length(digest)=64),
      contact_id uuid NOT NULL REFERENCES public.global_advisory_contacts(id),
      purpose text NOT NULL CHECK(purpose IN ('verify','unsubscribe')),
      consent_version uuid NOT NULL, expires_at timestamptz NOT NULL
    );
    CREATE INDEX global_advisory_token_contact ON public.global_advisory_tokens(contact_id);
    CREATE TABLE public.global_advisory_jobs (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      contact_id uuid NOT NULL REFERENCES public.global_advisory_contacts(id),
      generation uuid NOT NULL, vendor varchar(40) NOT NULL, vendor_advisory_id varchar(64) NOT NULL,
      cves text[] NOT NULL, priority_kev_cves text[] NOT NULL, evidence jsonb NOT NULL,
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      status text NOT NULL DEFAULT 'PENDING'
        CHECK(status IN ('PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN','CANCELLED')),
      attempts integer NOT NULL DEFAULT 0, batch_id uuid, lease_until timestamptz,
      next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz,
      UNIQUE(contact_id,vendor,vendor_advisory_id)
    );
    CREATE INDEX global_advisory_pending ON public.global_advisory_jobs(next_attempt_at)
      WHERE status='PENDING';
    CREATE TABLE public.global_advisory_invites (
      recipient uuid PRIMARY KEY, verified_at timestamptz NOT NULL, job_id uuid NOT NULL,
      requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), lease_until timestamptz,
      status text NOT NULL CHECK(status IN ('PENDING','RUNNING','ACCEPTED','FAILED','UNCERTAIN','CANCELLED'))
    );
    REVOKE ALL ON public.global_advisory_contacts,public.global_advisory_tokens,
      public.global_advisory_jobs,public.global_advisory_invites FROM PUBLIC;
    """)
    op.execute("""
    -- A known account must use its own authorized subscription. Even a disabled
    -- account retaining a verified address must not be bypassed as an external contact.
    CREATE FUNCTION public.global_advisory_known_email(value text) RETURNS boolean
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT EXISTS(SELECT 1 FROM public.local_recovery_addresses WHERE lower(verified_email)=lower(value))
        OR EXISTS(SELECT 1 FROM public.bootstrap_recovery_address WHERE lower(email)=lower(value))
        OR EXISTS(SELECT 1 FROM public.entra_advisory_accounts WHERE lower(mailbox)=lower(value))
    $$;
    CREATE FUNCTION public.global_advisory_legacy_overlap(value text,chosen text,customers uuid[])
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT EXISTS(SELECT 1 FROM public.external_notification_contacts c
        JOIN public.tenants t ON t.id=c.tenant_id
        WHERE lower(c.email)=lower(value) AND c.enabled AND t.retired_at IS NULL AND t.deleted_at IS NULL
          AND (chosen='all' OR c.tenant_id=ANY(customers)))
    $$;
    CREATE FUNCTION public.global_advisory_people()
      RETURNS TABLE(id uuid,name text,address text,verified_at timestamptz,subscribed boolean)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      WITH people AS (
        SELECT a.principal_id AS id,a.username::text AS name
        FROM public.managed_local_accounts a WHERE a.blocked_at IS NULL AND a.removed_at IS NULL
          AND a.temporary_until IS NULL AND
          (a.roles && ARRAY['operator','technician','viewer']::varchar[] OR EXISTS (
             SELECT 1 FROM public.managed_local_roles r WHERE r.id=ANY(a.roles)
               AND r.permissions && ARRAY['advisories_read','legacy_viewer_read']::varchar[]))
        UNION ALL
        SELECT b.principal_id,'operator'::text FROM public.bootstrap_local_credential b
          JOIN public.msp_grants g USING(principal_id) WHERE b.state='ACTIVE' AND g.role='admin'
        UNION ALL
        SELECT a.recipient,coalesce(NULLIF(p.display_name,''),NULLIF(p.account_handle,''),'Microsoft account')::text
          FROM public.entra_advisory_accounts a LEFT JOIN public.entra_assignment_profiles p
          ON p.entra_tenant_id=a.directory AND p.principal_id=a.object_id
        WHERE public.entra_advisory_live(a)
      )
      SELECT p.id,p.name,r.address,r.verified_at,coalesce(s.enabled AND s.verified_at=r.verified_at,false)
      FROM people p CROSS JOIN LATERAL public.personal_advisory_recipient(p.id) r
      LEFT JOIN public.personal_advisory_subscriptions s ON s.principal_id=p.id
    $$;
    CREATE FUNCTION public.global_advisory_mask(address text) RETURNS text
      LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
      SELECT left(split_part(address,'@',1),1)||'•••@'||split_part(address,'@',2)
    $$;
    CREATE FUNCTION public.global_advisory_list() RETURNS jsonb
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT jsonb_build_object(
        'items',COALESCE((SELECT jsonb_agg(jsonb_build_object(
          'id',c.id,'kind','external','email_masked',public.global_advisory_mask(c.email),
          'scope',c.scope,'customer_ids',c.customer_ids,'vendors',c.vendors,
          'critical',c.critical,'high',c.high,'kev',c.kev,'enabled',c.enabled,
          'verification_status',CASE WHEN c.verified_at IS NULL AND
               ((c.verification_status='PENDING' AND c.verification_requested_at<clock_timestamp()-interval '10 minutes')
               OR (c.verification_status IN ('ACCEPTED','UNCERTAIN') AND
                 c.verification_requested_at<clock_timestamp()-interval '24 hours'))
               THEN 'EXPIRED' ELSE c.verification_status END,
          'last_result',(SELECT jsonb_build_object('status',j.status,'created_at',j.created_at,
                        'completed_at',j.completed_at) FROM public.global_advisory_jobs j
            WHERE j.contact_id=c.id ORDER BY j.created_at DESC LIMIT 1))
          ORDER BY lower(c.email),c.id) FROM public.global_advisory_contacts c WHERE c.removed_at IS NULL),'[]'::jsonb),
        'accounts',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',p.id,'name',p.name,
          'email_masked',public.global_advisory_mask(p.address),'subscribed',p.subscribed,
          'invitation_status',i.status) ORDER BY lower(p.name),p.id)
          FROM public.global_advisory_people() p
          LEFT JOIN public.global_advisory_invites i ON i.recipient=p.id),'[]'::jsonb),
        'customers',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',t.id,'name',t.name)
          ORDER BY lower(t.name),t.id) FROM public.tenants t
          WHERE t.retired_at IS NULL AND t.deleted_at IS NULL),'[]'::jsonb))
    $$;
    CREATE FUNCTION public.global_advisory_cancel(person uuid) RETURNS void
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.global_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp()
      WHERE contact_id=person AND status='PENDING'
    $$;
    CREATE FUNCTION public.global_advisory_valid_scope(chosen text,customers uuid[]) RETURNS boolean
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT (chosen='all' AND cardinality(customers)=0) OR
        (chosen='customers' AND cardinality(customers) BETWEEN 1 AND 500 AND
          cardinality(customers)=(SELECT count(*) FROM public.tenants t
            WHERE t.id=ANY(customers) AND t.retired_at IS NULL AND t.deleted_at IS NULL))
    $$;
    CREATE FUNCTION public.global_advisory_request(person uuid) RETURNS boolean
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.global_advisory_contacts c SET verification_status='PENDING',
        verification_job=gen_random_uuid(),verification_requested_at=clock_timestamp(),verification_lease_until=NULL
      WHERE c.id=person AND c.removed_at IS NULL AND c.verified_at IS NULL
        AND NOT public.global_advisory_known_email(c.email)
        AND (c.verification_requested_at IS NULL OR c.verification_requested_at<=clock_timestamp()-interval '15 minutes');
      IF NOT FOUND THEN RETURN false; END IF;
      DELETE FROM public.global_advisory_tokens WHERE contact_id=person AND purpose='verify';
      RETURN true;
    END $$;
    CREATE FUNCTION public.global_advisory_save(person uuid,address text,chosen text,customers uuid[],
        choices text[],critical_only boolean,high_only boolean,kev_only boolean,turn_on boolean)
      RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE c public.global_advisory_contacts%ROWTYPE; expanded boolean; changed boolean;
    BEGIN
      IF address IS NOT NULL AND (length(address)>254 OR address !~ '^[^@[:space:]]+@[^@[:space:]]+$'
        OR public.global_advisory_known_email(address)) THEN RETURN NULL; END IF;
      IF NOT public.global_advisory_valid_scope(chosen,customers) OR choices IS NULL
         OR cardinality(choices) NOT BETWEEN 1 AND 3 OR NOT choices <@ ARRAY['fortinet','cisco','microsoft']::text[]
         OR critical_only IS NULL OR high_only IS NULL OR kev_only IS NULL OR turn_on IS NULL THEN RETURN NULL; END IF;
      IF person IS NULL THEN
        IF address IS NULL OR public.global_advisory_legacy_overlap(address,chosen,customers) THEN RETURN NULL; END IF;
        LOCK TABLE public.global_advisory_contacts IN SHARE ROW EXCLUSIVE MODE;
        IF (SELECT count(*) FROM public.global_advisory_contacts WHERE removed_at IS NULL)>=100 THEN RETURN NULL; END IF;
        INSERT INTO public.global_advisory_contacts(email,scope,customer_ids,vendors,critical,high,kev)
          VALUES(address,chosen,customers,choices,critical_only,high_only,kev_only)
          ON CONFLICT(lower(email)) DO UPDATE SET removed_at=NULL,scope=EXCLUDED.scope,
            customer_ids=EXCLUDED.customer_ids,vendors=EXCLUDED.vendors,critical=EXCLUDED.critical,
            high=EXCLUDED.high,kev=EXCLUDED.kev,verification_status='PENDING',
            verification_requested_at=NULL,generation=gen_random_uuid(),consent_version=gen_random_uuid()
          WHERE global_advisory_contacts.removed_at IS NOT NULL RETURNING id INTO person;
        IF person IS NULL THEN RETURN NULL; END IF;
        PERFORM public.global_advisory_request(person);
        RETURN person;
      END IF;
      SELECT * INTO c FROM public.global_advisory_contacts WHERE id=person AND removed_at IS NULL FOR UPDATE;
      IF NOT FOUND THEN RETURN NULL; END IF;
      address=coalesce(address,c.email);
      IF public.global_advisory_known_email(address) OR public.global_advisory_legacy_overlap(address,chosen,customers) THEN RETURN NULL; END IF;
      expanded=address IS DISTINCT FROM c.email OR NOT choices <@ c.vendors
        OR (chosen='all' AND c.scope='customers')
        OR (chosen='customers' AND c.scope='customers' AND NOT customers <@ c.customer_ids)
        OR ((c.critical OR c.high OR c.kev) AND NOT (critical_only OR high_only OR kev_only))
        OR ((c.critical OR c.high OR c.kev) AND ((critical_only AND NOT c.critical) OR (high_only AND NOT c.high) OR (kev_only AND NOT c.kev)));
      changed=expanded OR choices IS DISTINCT FROM c.vendors OR chosen IS DISTINCT FROM c.scope
        OR customers IS DISTINCT FROM c.customer_ids OR critical_only IS DISTINCT FROM c.critical
        OR high_only IS DISTINCT FROM c.high OR kev_only IS DISTINCT FROM c.kev OR turn_on IS DISTINCT FROM c.enabled;
      IF NOT turn_on AND c.verified_at IS NULL AND c.verification_status IN ('PENDING','RUNNING','ACCEPTED','UNCERTAIN') THEN
        DELETE FROM public.global_advisory_tokens WHERE contact_id=person;
        UPDATE public.global_advisory_contacts SET verification_status='CANCELLED',verification_job=NULL,
          verification_lease_until=NULL,verification_requested_at=NULL WHERE id=person;
        IF NOT changed THEN RETURN person; END IF;
      END IF;
      IF turn_on AND c.verified_at IS NULL AND NOT expanded AND NOT changed THEN
        PERFORM public.global_advisory_request(person);
        RETURN person;
      END IF;
      IF NOT changed THEN RETURN person; END IF;
      -- A pending link cannot silently acquire revised preferences; even narrowing
      -- requires a new link, unless the mailbox already consented to the broader scope.
      expanded=expanded OR (c.verified_at IS NULL AND
        (choices IS DISTINCT FROM c.vendors OR chosen IS DISTINCT FROM c.scope OR customers IS DISTINCT FROM c.customer_ids
         OR critical_only IS DISTINCT FROM c.critical OR high_only IS DISTINCT FROM c.high OR kev_only IS DISTINCT FROM c.kev));
      PERFORM public.global_advisory_cancel(person);
      IF expanded THEN DELETE FROM public.global_advisory_tokens WHERE contact_id=person; END IF;
      UPDATE public.global_advisory_contacts SET email=address,scope=chosen,customer_ids=customers,
        vendors=choices,critical=critical_only,high=high_only,kev=kev_only,generation=gen_random_uuid(),
        consent_version=CASE WHEN expanded THEN gen_random_uuid() ELSE consent_version END,
        verified_at=CASE WHEN expanded THEN NULL ELSE verified_at END,
        enabled=turn_on AND NOT expanded AND verified_at IS NOT NULL,
        enabled_at=clock_timestamp(),next_digest_at=clock_timestamp(),
        verification_status=CASE WHEN expanded THEN 'PENDING' ELSE verification_status END,
        verification_job=CASE WHEN expanded THEN NULL ELSE verification_job END,
        verification_requested_at=CASE WHEN expanded THEN NULL ELSE verification_requested_at END,
        verification_lease_until=CASE WHEN expanded THEN NULL ELSE verification_lease_until END
        WHERE id=person;
      IF expanded OR (turn_on AND c.verified_at IS NULL) THEN PERFORM public.global_advisory_request(person); END IF;
      RETURN person;
    END $$;
    CREATE FUNCTION public.global_advisory_remove(person uuid) RETURNS boolean
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      UPDATE public.global_advisory_contacts SET removed_at=clock_timestamp(),enabled=false,
        verified_at=NULL,verification_status='CANCELLED',generation=gen_random_uuid(),
        consent_version=gen_random_uuid(),verification_job=NULL
      WHERE id=person AND removed_at IS NULL;
      IF NOT FOUND THEN RETURN false; END IF;
      DELETE FROM public.global_advisory_tokens WHERE contact_id=person;
      PERFORM public.global_advisory_cancel(person);
      RETURN true;
    END $$;
    CREATE FUNCTION public.global_advisory_invite(people uuid[]) RETURNS boolean
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    BEGIN
      IF cardinality(people) NOT BETWEEN 1 AND 25 OR cardinality(people)<>
        (SELECT count(*) FROM public.global_advisory_people() p WHERE p.id=ANY(people))
        THEN RETURN false; END IF;
      INSERT INTO public.global_advisory_invites AS i(recipient,verified_at,job_id,status)
        SELECT p.id,p.verified_at,gen_random_uuid(),'PENDING' FROM public.global_advisory_people() p
        WHERE p.id=ANY(people) AND NOT p.subscribed
      ON CONFLICT(recipient) DO UPDATE SET verified_at=EXCLUDED.verified_at,job_id=EXCLUDED.job_id,
        status='PENDING',requested_at=clock_timestamp(),lease_until=NULL
      WHERE i.requested_at<=clock_timestamp()-interval '15 minutes' AND i.status<>'RUNNING';
      RETURN true;
    END $$;
    CREATE FUNCTION public.claim_global_advisory_invite()
      RETURNS TABLE(id uuid,address text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE job public.global_advisory_invites%ROWTYPE;
    BEGIN
      UPDATE public.global_advisory_invites SET status='UNCERTAIN' WHERE status='RUNNING' AND lease_until<=clock_timestamp();
      SELECT * INTO job FROM public.global_advisory_invites WHERE status='PENDING'
        ORDER BY requested_at,recipient LIMIT 1 FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      IF job.requested_at<clock_timestamp()-interval '10 minutes' OR NOT EXISTS(
        SELECT 1 FROM public.global_advisory_people() p
        WHERE p.id=job.recipient AND p.verified_at=job.verified_at AND NOT p.subscribed)
      THEN UPDATE public.global_advisory_invites SET status='CANCELLED' WHERE recipient=job.recipient; RETURN; END IF;
      UPDATE public.global_advisory_invites SET status='RUNNING',lease_until=clock_timestamp()+interval '60 seconds'
        WHERE recipient=job.recipient;
      RETURN QUERY SELECT job.job_id,p.address FROM public.global_advisory_people() p WHERE p.id=job.recipient;
    END $$;
    CREATE FUNCTION public.finish_global_advisory_invite(job uuid,result text) RETURNS void
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.global_advisory_invites SET status=result,lease_until=NULL
      WHERE job_id=job AND status='RUNNING' AND result IN ('ACCEPTED','FAILED','UNCERTAIN')
    $$;
    CREATE FUNCTION public.claim_global_advisory_verification(proof text)
      RETURNS TABLE(id uuid,job_id uuid,address text,scope text,customer_count bigint,vendors text[],critical boolean,high boolean,kev boolean)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE c public.global_advisory_contacts%ROWTYPE;
    BEGIN
      UPDATE public.global_advisory_contacts SET verification_status='UNCERTAIN'
      WHERE verification_status='RUNNING' AND verification_lease_until<=clock_timestamp();
      SELECT x.* INTO c FROM public.global_advisory_contacts x WHERE x.verification_status='PENDING'
        AND x.removed_at IS NULL AND x.verified_at IS NULL ORDER BY x.verification_requested_at,x.id LIMIT 1 FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      IF c.verification_requested_at IS NULL OR c.verification_requested_at<clock_timestamp()-interval '10 minutes'
         OR public.global_advisory_known_email(c.email) OR public.global_advisory_legacy_overlap(c.email,c.scope,c.customer_ids) OR NOT public.global_advisory_valid_scope(c.scope,c.customer_ids)
      THEN UPDATE public.global_advisory_contacts x SET verification_status='CANCELLED' WHERE x.id=c.id; RETURN; END IF;
      INSERT INTO public.global_advisory_tokens VALUES(proof,c.id,'verify',c.consent_version,clock_timestamp()+interval '24 hours');
      UPDATE public.global_advisory_contacts x SET verification_status='RUNNING',
        verification_lease_until=clock_timestamp()+interval '60 seconds' WHERE x.id=c.id;
      RETURN QUERY SELECT c.id,c.verification_job,c.email::text,c.scope,cardinality(c.customer_ids)::bigint,c.vendors,c.critical,c.high,c.kev;
    END $$;
    CREATE FUNCTION public.finish_global_advisory_verification(person uuid,job uuid,result text) RETURNS void
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.global_advisory_contacts SET verification_status=result,verification_lease_until=NULL
      WHERE id=person AND verification_job=job AND verification_status='RUNNING'
        AND result IN ('ACCEPTED','FAILED','UNCERTAIN')
    $$;
    CREATE FUNCTION public.redeem_global_advisory(proof text,operation text) RETURNS boolean
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE t public.global_advisory_tokens%ROWTYPE; c public.global_advisory_contacts%ROWTYPE;
    BEGIN
      SELECT * INTO t FROM public.global_advisory_tokens WHERE digest=proof AND purpose=operation
        AND expires_at>clock_timestamp();
      IF NOT FOUND THEN RETURN false; END IF;
      SELECT * INTO c FROM public.global_advisory_contacts WHERE id=t.contact_id AND removed_at IS NULL
        AND consent_version=t.consent_version FOR UPDATE;
      IF NOT FOUND THEN RETURN false; END IF;
      IF operation='verify' AND (public.global_advisory_known_email(c.email) OR public.global_advisory_legacy_overlap(c.email,c.scope,c.customer_ids)
        OR NOT public.global_advisory_valid_scope(c.scope,c.customer_ids)
        OR c.verified_at IS NOT NULL) THEN RETURN false; END IF;
      DELETE FROM public.global_advisory_tokens WHERE contact_id=c.id;
      PERFORM public.global_advisory_cancel(c.id);
      UPDATE public.global_advisory_contacts SET enabled=operation='verify',
        verified_at=CASE WHEN operation='verify' THEN clock_timestamp() ELSE NULL END,
        verification_status=CASE WHEN operation='verify' THEN 'VERIFIED' ELSE 'UNSUBSCRIBED' END,
        generation=gen_random_uuid(),enabled_at=clock_timestamp(),next_digest_at=clock_timestamp(),
        verification_job=NULL,verification_lease_until=NULL,
        consent_version=CASE WHEN operation='unsubscribe' THEN gen_random_uuid() ELSE consent_version END
      WHERE id=c.id;
      RETURN true;
    END $$;
    """)
    # Staging and worker functions follow in a separate statement.
    op.execute(DELIVERY_SQL)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")


DELIVERY_SQL = """
    CREATE FUNCTION public.global_advisory_candidates()
      RETURNS TABLE(vendor text,advisory_id text,first_seen_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT p.vendor::text,p.vendor_advisory_id::text,p.first_seen_at
      FROM public.advisory_live_publications p
      WHERE p.first_seen_at>=clock_timestamp()-interval '7 days'
        AND EXISTS(SELECT 1 FROM public.global_advisory_contacts c
          WHERE c.enabled AND c.removed_at IS NULL AND p.vendor=ANY(c.vendors)
            AND p.first_seen_at>=c.enabled_at
            AND (CASE WHEN p.published_at IS NOT NULL THEN p.published_at>=c.enabled_at
                  ELSE p.published_date >= (c.enabled_at AT TIME ZONE 'UTC')::date END)
            AND NOT EXISTS(SELECT 1 FROM public.global_advisory_jobs j
              WHERE j.contact_id=c.id AND j.vendor=p.vendor AND j.vendor_advisory_id=p.vendor_advisory_id)
            AND EXISTS (
              SELECT 1 FROM public.notification_outbox o
              JOIN public.findings f USING (tenant_id,asset_id,vendor,vendor_advisory_id)
              JOIN public.assets a ON a.tenant_id=f.tenant_id AND a.id=f.asset_id
              JOIN public.audit_events ae ON ae.tenant_id=a.tenant_id AND ae.object_id=a.id
              WHERE o.vendor=p.vendor AND o.vendor_advisory_id=p.vendor_advisory_id
                AND o.event_type='NEW_AFFECTED' AND o.created_at>=p.first_seen_at
                AND ae.action='ASSET_CREATED' AND ae.created_at<=p.first_seen_at
                AND f.match_state='AFFECTED' AND a.retired_at IS NULL
                AND (c.scope='all' OR o.tenant_id=ANY(c.customer_ids))
            )
        )
      ORDER BY p.first_seen_at DESC,p.vendor,p.vendor_advisory_id LIMIT 20
    $$;
    CREATE FUNCTION public.global_advisory_kev(ids text[]) RETURNS text[]
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT ARRAY(SELECT DISTINCT k.cve::text FROM public.kev_entries k WHERE k.cve=ANY(ids)
        AND k.snapshot_sha256=(SELECT s.sha256 FROM public.kev_snapshots s
              ORDER BY s.released_at DESC,s.imported_at DESC,s.sha256 DESC LIMIT 1) ORDER BY k.cve::text)
    $$;
    CREATE FUNCTION public.enqueue_global_advisory(vendor_name text,advisory_name text,snapshot jsonb)
      RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE c public.global_advisory_contacts%ROWTYPE; publication public.advisory_live_publications%ROWTYPE;
      selected jsonb; ids text[]; required_kev text[]; added integer:=0;
    BEGIN
      IF jsonb_typeof(snapshot)<>'array' OR jsonb_array_length(snapshot)=0
        OR NOT public.personal_advisory_evidence_valid(vendor_name,advisory_name,snapshot)
      THEN RETURN 0; END IF;
      SELECT * INTO publication FROM public.advisory_live_publications p
      WHERE p.vendor=vendor_name AND p.vendor_advisory_id=advisory_name
        AND p.first_seen_at>=clock_timestamp()-interval '7 days';
      IF NOT FOUND THEN RETURN 0; END IF;
      FOR c IN SELECT * FROM public.global_advisory_contacts x
        WHERE x.enabled AND x.removed_at IS NULL AND vendor_name=ANY(x.vendors)
          AND publication.first_seen_at>=x.enabled_at
          AND (CASE WHEN publication.published_at IS NOT NULL THEN publication.published_at>=x.enabled_at
                    ELSE publication.published_date >= (x.enabled_at AT TIME ZONE 'UTC')::date END)
          AND NOT public.global_advisory_known_email(x.email)
          AND NOT EXISTS(SELECT 1 FROM public.global_advisory_jobs j WHERE j.contact_id=x.id
            AND j.vendor=vendor_name AND j.vendor_advisory_id=advisory_name)
        FOR UPDATE
      LOOP
        -- Each evidence item belongs to this exact selected scope, existed before
        -- publication, and has its own new-source event; no cross-customer trigger.
        WITH items AS (
          SELECT g->>'tenant' AS tenant,i,
            ARRAY(SELECT DISTINCT cv FROM jsonb_array_elements_text(i->'mail_cves') cv
              WHERE cv ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
              AND (NOT(c.critical OR c.high OR c.kev)
                OR (c.critical AND i->'mail_critical_cves' ? cv)
                OR (c.high AND i->'mail_high_cves' ? cv)
                OR (c.kev AND cv=ANY(public.global_advisory_kev(ARRAY[cv]))))) AS qualified
          FROM jsonb_array_elements(snapshot) g CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
          WHERE (c.scope='all' OR (g->>'tenant')::uuid=ANY(c.customer_ids))
            AND EXISTS(SELECT 1 FROM public.audit_events a JOIN public.notification_outbox o
              ON o.tenant_id=a.tenant_id AND o.asset_id=a.object_id
              WHERE a.tenant_id=(g->>'tenant')::uuid AND a.object_id=(i->>'asset')::uuid
                AND a.action='ASSET_CREATED' AND a.created_at<=publication.first_seen_at
                AND o.vendor=vendor_name AND o.vendor_advisory_id=advisory_name
                AND o.event_type='NEW_AFFECTED' AND o.created_at>=publication.first_seen_at)
        ), groups AS (
          SELECT tenant,jsonb_agg(i || jsonb_build_object('mail_cves',qualified)) AS items
          FROM items WHERE cardinality(qualified)>0 GROUP BY tenant
        )
        SELECT jsonb_agg(jsonb_build_object('tenant',tenant,'items',items)) INTO selected FROM groups;
        IF selected IS NULL THEN CONTINUE; END IF;
        SELECT ARRAY(SELECT DISTINCT cv FROM jsonb_array_elements(selected) g
          CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
          CROSS JOIN LATERAL jsonb_array_elements_text(i->'mail_cves') cv) INTO ids;
        SELECT ARRAY(SELECT DISTINCT cv FROM jsonb_array_elements(selected) g
          CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
          CROSS JOIN LATERAL jsonb_array_elements_text(i->'mail_cves') cv
          WHERE c.kev AND NOT(c.critical AND i->'mail_critical_cves' ? cv)
            AND NOT(c.high AND i->'mail_high_cves' ? cv)
            AND cv=ANY(public.global_advisory_kev(ARRAY[cv]))) INTO required_kev;
        INSERT INTO public.global_advisory_jobs(contact_id,generation,vendor,vendor_advisory_id,cves,priority_kev_cves,evidence)
          VALUES(c.id,c.generation,vendor_name,advisory_name,ids,required_kev,selected)
          ON CONFLICT(contact_id,vendor,vendor_advisory_id) DO NOTHING;
        IF FOUND THEN added=added+1; END IF;
      END LOOP;
      RETURN added;
    END $$;
    CREATE FUNCTION public.global_advisory_valid_job(j public.global_advisory_jobs,c public.global_advisory_contacts)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT c.enabled AND c.removed_at IS NULL AND c.verified_at IS NOT NULL
        AND c.generation=j.generation AND j.vendor=ANY(c.vendors)
        AND NOT public.global_advisory_known_email(c.email)
        AND NOT public.global_advisory_legacy_overlap(c.email,c.scope,c.customer_ids)
        AND j.created_at>=clock_timestamp()-interval '7 days'
        AND j.priority_kev_cves <@ public.global_advisory_kev(j.priority_kev_cves)
        AND (c.scope='all' OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(j.evidence) g
          WHERE NOT (g->>'tenant')::uuid=ANY(c.customer_ids)))
        AND public.personal_advisory_evidence_valid(j.vendor,j.vendor_advisory_id,j.evidence)
    $$;
    CREATE FUNCTION public.global_advisory_projection(j public.global_advisory_jobs)
      RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      WITH facts AS (
        SELECT g->>'tenant' AS tenant,i FROM jsonb_array_elements(j.evidence) g
          CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
      ), grades AS (
        SELECT CASE r->>'severity' WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2
          WHEN 'LOW' THEN 1 WHEN 'NONE' THEN 0 END AS rank
        FROM facts CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i->'mail_ratings','[]'::jsonb)) r
        WHERE i->'mail_cves' ? (r->>'cve')
      )
      SELECT jsonb_build_object('vendor',j.vendor,'id',j.vendor_advisory_id,'cves',j.cves,
        'customers',(SELECT count(DISTINCT tenant) FROM facts),
        'devices',(SELECT count(DISTINCT (tenant,i->>'asset')) FROM facts),
        'severity',(SELECT CASE max(rank) WHEN 4 THEN 'Critical' WHEN 3 THEN 'High'
          WHEN 2 THEN 'Medium' WHEN 1 THEN 'Low' WHEN 0 THEN 'None' ELSE 'Unscored' END FROM grades),
        -- mail_score exists only when every matched CVE on that evidence row agrees.
        -- Retain a numerical score only if ALL selected rows agree; otherwise omit.
        'cvss_base_score',(SELECT CASE
          WHEN count(DISTINCT i->>'mail_severity')=1 AND count(DISTINCT i->>'mail_score')=1
            AND bool_and(CASE WHEN jsonb_typeof(i->'mail_score')='number'
              AND i->>'mail_severity' IN ('CRITICAL','HIGH','MEDIUM','LOW','NONE')
              THEN (i->>'mail_score')::numeric BETWEEN 0 AND 10 ELSE false END)
          THEN min(CASE WHEN jsonb_typeof(i->'mail_score')='number' THEN (i->>'mail_score')::numeric END)
          END FROM facts),
        'source_context',COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'cve',p.cve,'description',p.description) ORDER BY p.cve) FROM (
            SELECT m->>'cve' AS cve,min(m->>'description') AS description FROM facts
            CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i->'mail_context','[]'::jsonb)) m
            WHERE i->'mail_cves' ? (m->>'cve') AND m->>'cve'=ANY(j.cves)
              AND length(m->>'description') BETWEEN 3 AND 240
            GROUP BY m->>'cve' HAVING count(DISTINCT m->>'description')=1
            ORDER BY cve LIMIT 2) p), '[]'::jsonb),
        'title',(SELECT CASE WHEN count(DISTINCT i->>'mail_title')=1 THEN min(i->>'mail_title') END
          FROM facts WHERE length(i->>'mail_title') BETWEEN 1 AND 240),
        'products',COALESCE((SELECT jsonb_agg(p.product ORDER BY p.product) FROM (
          SELECT DISTINCT i->>'mail_product' AS product FROM facts
          WHERE length(i->>'mail_product') BETWEEN 1 AND 80 ORDER BY product LIMIT 25) p),'[]'::jsonb),
        'kev_cves',public.global_advisory_kev(j.cves))
    $$;
    CREATE FUNCTION public.claim_global_advisory(proof text)
      RETURNS TABLE(batch_id uuid,address text,advisories jsonb)
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE job public.global_advisory_jobs%ROWTYPE; c public.global_advisory_contacts%ROWTYPE; batch uuid;
    BEGIN
      UPDATE public.global_advisory_jobs SET status='UNCERTAIN',completed_at=clock_timestamp()
        WHERE status='RUNNING' AND lease_until<=clock_timestamp();
      SELECT j.* INTO job FROM public.global_advisory_jobs j
        JOIN public.global_advisory_contacts x ON x.id=j.contact_id
        WHERE j.status='PENDING' AND j.next_attempt_at<=clock_timestamp()
          AND (j.batch_id IS NOT NULL OR x.next_digest_at<=clock_timestamp())
        ORDER BY j.next_attempt_at,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED;
      IF NOT FOUND THEN RETURN; END IF;
      SELECT * INTO c FROM public.global_advisory_contacts x WHERE x.id=job.contact_id FOR UPDATE;
      IF NOT public.global_advisory_valid_job(job,c) THEN
        UPDATE public.global_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp() WHERE id=job.id;
        RETURN;
      END IF;
      IF job.batch_id IS NULL AND c.next_digest_at>clock_timestamp() THEN RETURN; END IF;
      batch=COALESCE(job.batch_id,job.id);
      IF job.batch_id IS NULL THEN
        UPDATE public.global_advisory_jobs j SET batch_id=batch
          WHERE j.id IN (SELECT q.id FROM public.global_advisory_jobs q
            WHERE q.contact_id=c.id AND q.generation=c.generation AND q.status='PENDING'
              AND q.batch_id IS NULL AND q.next_attempt_at<=clock_timestamp()
            ORDER BY q.next_attempt_at,q.id LIMIT 10 FOR UPDATE SKIP LOCKED);
        UPDATE public.global_advisory_contacts SET next_digest_at=clock_timestamp()+interval '15 minutes' WHERE id=c.id;
      END IF;
      UPDATE public.global_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE j.batch_id=batch AND j.status='PENDING' AND NOT public.global_advisory_valid_job(j,c);
      UPDATE public.global_advisory_jobs j SET status='RUNNING',attempts=j.attempts+1,
        lease_until=clock_timestamp()+interval '60 seconds'
        WHERE j.batch_id=batch AND j.status='PENDING';
      IF NOT FOUND THEN RETURN; END IF;
      DELETE FROM public.global_advisory_tokens WHERE contact_id=c.id AND expires_at<=clock_timestamp();
      INSERT INTO public.global_advisory_tokens VALUES(proof,c.id,'unsubscribe',c.consent_version,clock_timestamp()+interval '90 days');
      RETURN QUERY SELECT batch,c.email::text,jsonb_agg(public.global_advisory_projection(j)
        ORDER BY j.vendor,j.vendor_advisory_id) FROM public.global_advisory_jobs j
        WHERE j.batch_id=batch AND j.status='RUNNING';
    END $$;
    CREATE FUNCTION public.dispatch_global_advisory(batch uuid,destination text) RETURNS boolean
      LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid; c public.global_advisory_contacts%ROWTYPE;
    BEGIN
      SELECT j.contact_id INTO target FROM public.global_advisory_jobs j
        WHERE j.batch_id=batch AND j.status='RUNNING' AND j.lease_until>clock_timestamp() LIMIT 1;
      IF NOT FOUND THEN RETURN false; END IF;
      SELECT * INTO c FROM public.global_advisory_contacts WHERE id=target FOR UPDATE;
      IF c.email=destination AND NOT EXISTS(SELECT 1 FROM public.global_advisory_jobs j
        WHERE j.batch_id=batch AND j.status='RUNNING'
          AND (j.lease_until<=clock_timestamp() OR NOT public.global_advisory_valid_job(j,c))) THEN RETURN true; END IF;
      UPDATE public.global_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp(),lease_until=NULL
        WHERE j.batch_id=batch AND j.status='RUNNING';
      RETURN false;
    END $$;
    CREATE FUNCTION public.finish_global_advisory(batch uuid,result text) RETURNS void
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      UPDATE public.global_advisory_jobs j SET status=CASE
        WHEN result='TEMPORARY' AND j.attempts<3 THEN 'PENDING'
        WHEN result='TEMPORARY' THEN 'FAILED' ELSE result END,
        lease_until=NULL,next_attempt_at=clock_timestamp()+CASE WHEN j.attempts=1
          THEN interval '30 seconds' ELSE interval '120 seconds' END,
        completed_at=CASE WHEN result='TEMPORARY' AND j.attempts<3 THEN NULL ELSE clock_timestamp() END
      WHERE j.batch_id=batch AND j.status='RUNNING' AND result IN ('ACCEPTED','FAILED','UNCERTAIN','TEMPORARY')
    $$;
    REVOKE ALL ON FUNCTION public.global_advisory_known_email(text),public.global_advisory_legacy_overlap(text,text,uuid[]),public.global_advisory_people(),
      public.global_advisory_mask(text),public.global_advisory_list(),public.global_advisory_cancel(uuid),
      public.global_advisory_valid_scope(text,uuid[]),public.global_advisory_request(uuid),
      public.global_advisory_save(uuid,text,text,uuid[],text[],boolean,boolean,boolean,boolean),
      public.global_advisory_remove(uuid),public.global_advisory_invite(uuid[]),
      public.claim_global_advisory_invite(),public.finish_global_advisory_invite(uuid,text),
      public.claim_global_advisory_verification(text),public.finish_global_advisory_verification(uuid,uuid,text),
      public.redeem_global_advisory(text,text),public.global_advisory_candidates(),
      public.global_advisory_kev(text[]),public.enqueue_global_advisory(text,text,jsonb),
      public.global_advisory_valid_job(public.global_advisory_jobs,public.global_advisory_contacts),
      public.global_advisory_projection(public.global_advisory_jobs),
      public.claim_global_advisory(text),public.dispatch_global_advisory(uuid,text),
      public.finish_global_advisory(uuid,text) FROM PUBLIC;
"""
