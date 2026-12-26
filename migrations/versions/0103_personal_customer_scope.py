"""Restrict a personal advisory opt-in to an exact set of active customers."""
# ruff: noqa: E501
from alembic import op

revision = "0103_personal_scope"
down_revision = "0102_global_recipients"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE public.personal_advisory_subscriptions ADD COLUMN scope text NOT NULL DEFAULT 'all',
      ADD COLUMN customer_ids uuid[] NOT NULL DEFAULT ARRAY[]::uuid[],
      ADD CONSTRAINT personal_advisory_scope CHECK(
        (scope='all' AND cardinality(customer_ids)=0) OR
        (scope='customers' AND cardinality(customer_ids) BETWEEN 1 AND 500));
    -- Existing subscriptions stay exactly as they were. Scope selection is only
    -- available to the authenticated globally authorized personal recipient.
    CREATE FUNCTION public.personal_scope_recipient(person uuid,session_id text) RETURNS uuid
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT p.id FROM public.global_advisory_people() p
      WHERE session_id IS NULL AND p.id=person
        AND NOT EXISTS(SELECT 1 FROM public.entra_advisory_accounts a WHERE a.recipient=p.id)
      UNION ALL
      SELECT p.id FROM public.global_advisory_people() p
      JOIN public.entra_advisory_accounts a ON a.recipient=p.id
      JOIN public.auth_sessions h ON h.principal_id=a.object_id AND h.entra_tenant_id=a.directory
        AND h.mail_activation=a.activation
      WHERE session_id IS NOT NULL AND a.object_id=person AND h.id_hash=session_id
        AND h.entra_app_role IN ('admin','analyst','viewer')
        AND least(h.expires_at,h.absolute_expires_at)>clock_timestamp()
        AND public.entra_advisory_live(a)
    $$;
    CREATE FUNCTION public.personal_scope_status(person uuid,session_id text) RETURNS jsonb
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT jsonb_build_object('scope',COALESCE(s.scope,'all'),'customer_ids',COALESCE(s.customer_ids,ARRAY[]::uuid[]),
        'customers',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',t.id,'name',t.name)
          ORDER BY lower(t.name),t.id) FROM public.tenants t
          WHERE p.id IS NOT NULL AND t.retired_at IS NULL AND t.deleted_at IS NULL),'[]'::jsonb))
      FROM (SELECT public.personal_scope_recipient(person,session_id) AS id) p
      LEFT JOIN public.personal_advisory_subscriptions s ON s.principal_id=p.id
    $$;
    CREATE FUNCTION public.configure_personal_scope(person uuid,session_id text,chosen text,customers uuid[])
      RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE target uuid;
    BEGIN
      target=public.personal_scope_recipient(person,session_id);
      IF target IS NULL OR NOT public.global_advisory_valid_scope(chosen,customers) THEN RETURN false; END IF;
      -- Called in the same transaction as the existing authenticated opt-in.
      -- Scope changes restart the new-publication boundary and cancel old jobs.
      UPDATE public.personal_advisory_subscriptions SET scope=chosen,customer_ids=customers,
        generation=gen_random_uuid(),enabled_at=clock_timestamp(),next_digest_at=clock_timestamp()
        WHERE principal_id=target AND (scope IS DISTINCT FROM chosen OR customer_ids IS DISTINCT FROM customers);
      IF FOUND THEN
        UPDATE public.personal_advisory_jobs j SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE j.principal_id=target AND j.status='PENDING';
      END IF;
      RETURN EXISTS(SELECT 1 FROM public.personal_advisory_subscriptions WHERE principal_id=target);
    END $$;
    CREATE FUNCTION public.personal_advisory_scope_valid(j public.personal_advisory_jobs)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT EXISTS(SELECT 1 FROM public.personal_advisory_subscriptions s
        JOIN public.global_advisory_people() p ON p.id=s.principal_id AND p.verified_at=s.verified_at
        WHERE s.principal_id=j.principal_id AND s.generation=j.generation AND s.enabled
        AND (s.scope='all' OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(j.evidence) g
          WHERE NOT (g->>'tenant')::uuid=ANY(s.customer_ids))))
    $$;
    CREATE OR REPLACE FUNCTION public.personal_advisory_candidates()
      RETURNS TABLE(vendor text,advisory_id text,first_seen_at timestamptz)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT p.vendor::text,p.vendor_advisory_id::text,p.first_seen_at
      FROM public.advisory_live_publications p
      WHERE p.first_seen_at>=clock_timestamp()-interval '7 days'
        AND EXISTS(SELECT 1 FROM public.personal_advisory_subscriptions s
          JOIN public.global_advisory_people() r ON r.id=s.principal_id AND r.verified_at=s.verified_at
          WHERE s.enabled AND p.vendor=ANY(s.vendors) AND p.first_seen_at>=s.enabled_at
            AND (CASE WHEN p.published_at IS NOT NULL THEN p.published_at>=s.enabled_at
                      ELSE p.published_date >= (s.enabled_at AT TIME ZONE 'UTC')::date END)
            AND NOT EXISTS(SELECT 1 FROM public.personal_advisory_jobs j
              WHERE j.principal_id=s.principal_id AND j.vendor=p.vendor AND j.vendor_advisory_id=p.vendor_advisory_id)
            AND EXISTS (
              SELECT 1 FROM public.notification_outbox o
              JOIN public.findings f USING (tenant_id,asset_id,vendor,vendor_advisory_id)
              JOIN public.assets a ON a.tenant_id=f.tenant_id AND a.id=f.asset_id
              JOIN public.audit_events ae ON ae.tenant_id=a.tenant_id AND ae.object_id=a.id
              WHERE o.vendor=p.vendor AND o.vendor_advisory_id=p.vendor_advisory_id
                AND o.event_type='NEW_AFFECTED' AND o.created_at>=p.first_seen_at
                AND ae.action='ASSET_CREATED' AND ae.created_at<=p.first_seen_at
                AND f.match_state='AFFECTED' AND a.retired_at IS NULL
                AND (s.scope='all' OR o.tenant_id=ANY(s.customer_ids))
            )
        )
      ORDER BY p.first_seen_at DESC,p.vendor,p.vendor_advisory_id LIMIT 20
    $$;
    CREATE OR REPLACE FUNCTION public.enqueue_personal_advisory(
      vendor_name text,advisory_name text,ids text[],snapshot jsonb)
      RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DECLARE s public.personal_advisory_subscriptions%ROWTYPE;
      p public.advisory_live_publications%ROWTYPE; selected jsonb; selected_ids text[]; added integer:=0;
    BEGIN
      IF cardinality(ids)=0 OR EXISTS (SELECT 1 FROM unnest(ids) i WHERE i !~ '^CVE-[0-9]{4}-[0-9]{4,}$')
         OR jsonb_array_length(snapshot)=0 OR NOT public.personal_advisory_evidence_valid(
        vendor_name,advisory_name,snapshot) THEN RETURN 0; END IF;
      SELECT * INTO p FROM public.advisory_live_publications x WHERE x.vendor=vendor_name
        AND x.vendor_advisory_id=advisory_name AND x.first_seen_at>=clock_timestamp()-interval '7 days';
      IF NOT FOUND THEN RETURN 0; END IF;
      FOR s IN SELECT x.* FROM public.personal_advisory_subscriptions x
        JOIN public.global_advisory_people() r ON r.id=x.principal_id AND r.verified_at=x.verified_at
        WHERE x.enabled AND p.vendor=ANY(x.vendors) AND p.first_seen_at>=x.enabled_at
          AND (CASE WHEN p.published_at IS NOT NULL THEN p.published_at>=x.enabled_at
                    ELSE p.published_date >= (x.enabled_at AT TIME ZONE 'UTC')::date END)
          AND NOT EXISTS(SELECT 1 FROM public.personal_advisory_jobs j
            WHERE j.principal_id=x.principal_id AND j.vendor=p.vendor AND j.vendor_advisory_id=p.vendor_advisory_id)
        FOR UPDATE OF x
      LOOP
        IF s.scope='all' THEN
          selected=snapshot; selected_ids=ids;
        ELSE
          -- Derive CVE list exclusively from the recipient's selected evidence.
          -- Missing exact-CVE data must not borrow a CVE from another customer.
          WITH groups AS (
            SELECT g->>'tenant' AS tenant,jsonb_agg(i) AS items
            FROM jsonb_array_elements(snapshot) g CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
            WHERE (g->>'tenant')::uuid=ANY(s.customer_ids)
              AND jsonb_typeof(i->'mail_cves')='array' AND jsonb_array_length(i->'mail_cves')>0
            GROUP BY g->>'tenant'
          )
          SELECT jsonb_agg(jsonb_build_object('tenant',tenant,'items',items)) INTO selected FROM groups;
          IF selected IS NULL THEN CONTINUE; END IF;
          SELECT ARRAY(SELECT DISTINCT cv FROM jsonb_array_elements(selected) g
            CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
            CROSS JOIN LATERAL jsonb_array_elements_text(i->'mail_cves') cv
            WHERE cv ~ '^CVE-[0-9]{4}-[0-9]{4,}$' AND cv=ANY(ids)) INTO selected_ids;
        END IF;
        IF cardinality(selected_ids)=0 OR NOT EXISTS (
          SELECT 1 FROM jsonb_array_elements(selected) g CROSS JOIN LATERAL jsonb_array_elements(g->'items') i
          JOIN public.audit_events a ON a.tenant_id=(g->>'tenant')::uuid
            AND a.object_id=(i->>'asset')::uuid AND a.action='ASSET_CREATED'
          JOIN public.notification_outbox o ON o.tenant_id=a.tenant_id AND o.asset_id=a.object_id
          WHERE a.created_at<=p.first_seen_at AND o.vendor=p.vendor
            AND o.vendor_advisory_id=p.vendor_advisory_id
            AND o.event_type='NEW_AFFECTED' AND o.created_at>=p.first_seen_at
        ) OR NOT public.personal_advisory_evidence_valid(vendor_name,advisory_name,selected) THEN CONTINUE; END IF;
        INSERT INTO public.personal_advisory_jobs(id,principal_id,generation,vendor,vendor_advisory_id,cves,evidence)
          VALUES(gen_random_uuid(),s.principal_id,s.generation,p.vendor,p.vendor_advisory_id,selected_ids,selected)
          ON CONFLICT(principal_id,vendor,vendor_advisory_id) DO NOTHING;
        IF FOUND THEN added=added+1; END IF;
      END LOOP;
      RETURN added;
    END $$;
    REVOKE ALL ON FUNCTION public.personal_scope_recipient(uuid,text),public.personal_scope_status(uuid,text),
      public.configure_personal_scope(uuid,text,text,uuid[]),
      public.personal_advisory_scope_valid(public.personal_advisory_jobs) FROM PUBLIC;
    """)
    # Keep deployed 0100 projection, claim state machine and Graph dispatch proof
    # unchanged. Fail migration if the expected function body is not present.
    _patch("public.claim_personal_advisory(text)",
           "OR NOT public.personal_advisory_evidence_valid(j.vendor,j.vendor_advisory_id,j.evidence)",
           "OR NOT public.personal_advisory_scope_valid(j) "
           "OR NOT public.personal_advisory_evidence_valid(j.vendor,j.vendor_advisory_id,j.evidence)")
    _patch("public.personal_advisory_dispatch(uuid,text)",
           "AND s.enabled AND r.address=destination LIMIT 1;",
           "AND s.enabled AND r.address=destination AND public.personal_advisory_scope_valid(j) "
           "AND public.personal_advisory_evidence_valid(j.vendor,j.vendor_advisory_id,j.evidence) LIMIT 1;")


def _patch(function: str, old: str, new: str) -> None:
    op.execute(f"""
    DO $scope$
    DECLARE definition text;
    BEGIN
      SELECT pg_get_functiondef('{function}'::regprocedure) INTO definition;
      IF definition IS NULL OR
         (length(definition)-length(replace(definition,$old${old}$old$, '')))<>length($old${old}$old$)
      THEN RAISE EXCEPTION 'Unexpected personal advisory function definition'; END IF;
      EXECUTE replace(definition,$old${old}$old$,$new${new}$new$);
    END $scope$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
