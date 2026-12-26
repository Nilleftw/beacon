"""Opt-in High severity for the existing customer notification settings."""

from alembic import op

revision = "0104_legacy_alert_high"
down_revision = "0103_personal_scope"
branch_labels = None
depends_on = None

TABLES = ("finding_alert_subscriptions", "external_notification_contacts")

_OLD = "OR public.finding_alert_evidence_invalid(job) THEN"
_NEW = ("OR public.finding_alert_evidence_invalid(job)"
        " OR public.finding_alert_priorities_invalid(job) THEN")


def _claim_predicate(before: str, after: str) -> None:
    for fn in ("public.claim_finding_alert()", "public.claim_external_finding_alert(text)"):
        op.execute(f"""
        DO $priority_claim$
        DECLARE definition text;
        BEGIN
          SELECT pg_get_functiondef('{fn}'::regprocedure) INTO definition;
          IF definition IS NULL OR
             (length(definition)-length(replace(definition,$before$BEFORE_MARK$before$,'')))
               <>length($before$BEFORE_MARK$before$)
          THEN RAISE EXCEPTION 'Unexpected customer advisory claim definition'; END IF;
          EXECUTE replace(definition,$before$BEFORE_MARK$before$,$after$AFTER_MARK$after$);
        END
        $priority_claim$;
        """.replace("BEFORE_MARK", before).replace("AFTER_MARK", after))


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ADD COLUMN high boolean NOT NULL DEFAULT false")
        op.execute(f"""
        DO $$
        DECLARE name text;
        BEGIN
          SELECT conname INTO STRICT name FROM pg_constraint
          WHERE conrelid='public.{table}'::regclass
            AND contype='c' AND pg_get_expr(conbin,conrelid)='(critical OR kev)';
          EXECUTE format('ALTER TABLE public.{table} DROP CONSTRAINT %I',name);
          ALTER TABLE public.{table} ADD CONSTRAINT ck_{table}_priority CHECK (critical OR high OR kev);
        END $$;
        """)
    # Keep the original verification claim function and existing grant intact.
    # Return only three priority booleans for the exact freshly claimed row;
    # the isolated SMTP role never gets direct customer-contact table access.
    op.execute("""
    CREATE FUNCTION public.finding_alert_priorities_invalid(job public.finding_alert_jobs)
      RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      WITH priorities AS (
        SELECT s.critical,s.high,s.kev FROM public.finding_alert_subscriptions s
        WHERE job.contact_id IS NULL AND s.tenant_id=job.tenant_id
          AND s.generation=job.generation AND s.enabled
        UNION ALL
        SELECT c.critical,c.high,c.kev FROM public.external_notification_contacts c
        WHERE job.contact_id=c.id AND c.tenant_id=job.tenant_id
          AND c.generation=job.generation AND c.enabled AND c.verified_at IS NOT NULL
      )
      SELECT NOT EXISTS (SELECT 1 FROM priorities) OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(job.items) i
        CROSS JOIN LATERAL jsonb_array_elements_text(i->'cves') cv
        WHERE NOT EXISTS (SELECT 1 FROM priorities p WHERE
          (p.critical AND coalesce(i->'critical_cves','[]'::jsonb) ? cv.value)
          OR (p.high AND coalesce(i->'high_cves','[]'::jsonb) ? cv.value)
          OR (p.kev AND coalesce(i->'kev_cves','[]'::jsonb) ? cv.value))
      );
    $$;
    REVOKE ALL ON FUNCTION public.finding_alert_priorities_invalid(public.finding_alert_jobs) FROM PUBLIC;
    CREATE FUNCTION public.claim_external_verification_priorities(token_digest text)
      RETURNS TABLE(tenant_id uuid,contact_id uuid,job_id uuid,address text,
                    critical boolean,high boolean,kev boolean)
      LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      SELECT j.tenant_id,j.contact_id,j.job_id,j.address,c.critical,c.high,c.kev
      FROM public.claim_external_verification(token_digest) j
      JOIN public.external_notification_contacts c ON c.tenant_id=j.tenant_id AND c.id=j.contact_id;
    $$;
    REVOKE ALL ON FUNCTION public.claim_external_verification_priorities(text) FROM PUBLIC;
    """)
    _claim_predicate(_OLD, _NEW)


def downgrade() -> None:
    # Old claim functions do not understand High. Never replay a job containing
    # High evidence after reverting this migration, even if it also matched KEV.
    op.execute("""
    UPDATE public.finding_alert_jobs j SET
      status=CASE WHEN j.status='RUNNING' THEN 'UNCERTAIN' ELSE 'CANCELLED' END,
      completed_at=clock_timestamp(),lease_until=NULL
    WHERE j.status IN ('PENDING','RUNNING') AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(j.items) i
      WHERE jsonb_array_length(coalesce(i->'high_cves','[]'::jsonb))>0);
    """)
    _claim_predicate(_NEW, _OLD)
    op.execute("DROP FUNCTION public.finding_alert_priorities_invalid(public.finding_alert_jobs)")
    op.execute("DROP FUNCTION public.claim_external_verification_priorities(text)")
    for table in TABLES:
        # Never silently subscribe High-only recipients to Critical or KEV.
        op.execute(f"UPDATE public.{table} SET enabled=false WHERE high AND NOT critical AND NOT kev")
        op.execute(f"UPDATE public.{table} SET critical=true WHERE NOT critical AND NOT kev")
        op.execute(f"ALTER TABLE public.{table} DROP CONSTRAINT ck_{table}_priority")
        op.execute(f"ALTER TABLE public.{table} DROP COLUMN high")
        op.execute(f"ALTER TABLE public.{table} ADD CHECK (critical OR kev)")
