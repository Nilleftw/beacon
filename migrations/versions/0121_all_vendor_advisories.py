"""Expand existing opt-in notification and report authorization to all public vendors.

Preserve prior selected vendors, consent, generations, history and existing
security-definer authorization. Updating the two established validation guards
in-place retains function identity and explicit role grants.
"""
from alembic import op

revision = "0121_all_vendor_advisories"
down_revision = "0120_api_tokens"
branch_labels = None
depends_on = None

VENDORS = "'fortinet','cisco','microsoft','juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate'"


def upgrade() -> None:
    op.execute(f"""
        ALTER TABLE public.personal_advisory_subscriptions
          DROP CONSTRAINT personal_advisory_subscriptions_vendors_check,
          ADD CONSTRAINT personal_advisory_subscriptions_vendors_check
            CHECK(vendors <@ ARRAY[{VENDORS}]::text[] AND cardinality(vendors)<=9);
        ALTER TABLE public.global_advisory_contacts
          DROP CONSTRAINT global_advisory_contacts_vendors_check,
          ADD CONSTRAINT global_advisory_contacts_vendors_check
            CHECK(cardinality(vendors) BETWEEN 1 AND 9 AND vendors <@ ARRAY[{VENDORS}]::text[]);
        ALTER TABLE public.report_mail_jobs
          DROP CONSTRAINT report_mail_jobs_vendor_check,
          ADD CONSTRAINT report_mail_jobs_vendor_check CHECK(vendor IN ({VENDORS}));
        ALTER TABLE public.advisory_live_publications
          DROP CONSTRAINT advisory_live_publications_source_kind_check,
          ADD CONSTRAINT advisory_live_publications_source_kind_check
            CHECK(source_kind IN ('FORTINET_RSS','CISCO_CHANGES','MSRC_CURRENT',
                                  'CVE_GIT_DELTA','HPE_CURRENT','NETGATE_CURRENT'));
        ALTER TABLE public.cve_selection ADD COLUMN enabled_changed_at timestamptz NOT NULL
          DEFAULT clock_timestamp();
        CREATE FUNCTION public.stamp_vendor_enabled_change() RETURNS trigger
          LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
          BEGIN
            IF NEW.enabled IS DISTINCT FROM OLD.enabled THEN
              NEW.enabled_changed_at := clock_timestamp();
            END IF;
            RETURN NEW;
          END $$;
        CREATE TRIGGER cve_selection_enabled_changed BEFORE UPDATE OF enabled ON public.cve_selection
          FOR EACH ROW EXECUTE FUNCTION public.stamp_vendor_enabled_change();
        REVOKE ALL ON FUNCTION public.stamp_vendor_enabled_change() FROM PUBLIC;
        DO $migration$
        DECLARE definition text; revised text; signature text; alias text; actor text;
        BEGIN
          SELECT pg_get_functiondef('public.configure_personal_advisory_subscription(uuid,boolean,text[])'
                                  ::regprocedure) INTO definition;
          revised := replace(replace(definition, 'ARRAY[''fortinet'',''cisco'',''microsoft'']',
              'ARRAY[{VENDORS.replace("'", "''")}]'), 'cardinality(choices)>3', 'cardinality(choices)>9');
          IF revised=definition OR position('cardinality(choices)>9' in revised)=0
            THEN RAISE EXCEPTION 'Missing personal advisory validation guard'; END IF;
          EXECUTE revised;
          SELECT pg_get_functiondef('public.global_advisory_save(uuid,text,text,uuid[],text[],'
              'boolean,boolean,boolean,boolean)'::regprocedure) INTO definition;
          revised := replace(replace(definition, 'ARRAY[''fortinet'',''cisco'',''microsoft'']',
              'ARRAY[{VENDORS.replace("'", "''")}]'),
              'cardinality(choices) NOT BETWEEN 1 AND 3', 'cardinality(choices) NOT BETWEEN 1 AND 9');
          IF revised=definition OR position('cardinality(choices) NOT BETWEEN 1 AND 9' in revised)=0
            THEN RAISE EXCEPTION 'Missing global advisory validation guard'; END IF;
          EXECUTE revised;
          -- Netgate publishes the signed Announced day, not an exact time.
          -- A subscriber who opts in during that day must not receive the older
          -- publication. Keep the native source rules unchanged.
          FOR signature,alias,actor IN VALUES
            ('public.personal_advisory_candidates()', 'p', 's'),
            ('public.enqueue_personal_advisory(text,text,text[],jsonb)', 'p', 'x'),
            ('public.global_advisory_candidates()', 'p', 'c'),
            ('public.enqueue_global_advisory(text,text,jsonb)', 'publication', 'x')
          LOOP
            SELECT pg_get_functiondef(signature::regprocedure) INTO definition;
            revised := replace(definition, alias || '.published_date >= (' || actor || '.enabled_at',
              '(' || alias || '.source_kind <> ''NETGATE_CURRENT'' OR ' ||
              alias || '.published_date > (' || actor || '.enabled_at AT TIME ZONE ''UTC'')::date) AND ' ||
              alias || '.published_date >= (' || actor || '.enabled_at');
            IF revised=definition THEN RAISE EXCEPTION 'Missing publication date guard: %',signature; END IF;
            EXECUTE revised;
          END LOOP;
        END $migration$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
