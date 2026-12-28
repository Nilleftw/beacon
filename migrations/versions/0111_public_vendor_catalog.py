"""Public-only catalogue snapshots and a narrowly scoped public model seeder."""

from alembic import op

revision = "0111_public_vendor_catalog"
down_revision = "0110_cve_selection"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE vendor_catalog_snapshots (
            vendor text PRIMARY KEY CHECK (vendor IN ('palo_alto')),
            state text NOT NULL CHECK (state IN ('success','failed','syncing')),
            attempted_at timestamptz NOT NULL DEFAULT now(),
            success_at timestamptz,
            payload jsonb
        );
        CREATE FUNCTION public.seed_public_panos_models(names jsonb)
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, public AS $$
        BEGIN
            IF jsonb_typeof(names) <> 'array' OR jsonb_array_length(names) > 500 THEN
                RAISE EXCEPTION 'Invalid public model catalog';
            END IF;
            IF EXISTS (
                SELECT FROM jsonb_array_elements_text(names) AS model
                WHERE model !~ '^(PA|VM)-[0-9][A-Z0-9-]{0,40}$'
            ) THEN RAISE EXCEPTION 'Invalid public model name'; END IF;
            PERFORM pg_advisory_xact_lock(1180126531,1128354865);
            WITH models AS (
                INSERT INTO public.device_models (vendor, family, id, name, inventory_only)
                SELECT 'palo_alto', 'PAN-OS', gen_random_uuid(), model, false
                FROM (SELECT DISTINCT jsonb_array_elements_text(names) AS model) m
                WHERE NOT EXISTS (SELECT FROM public.device_model_names n
                    WHERE n.vendor='palo_alto' AND n.family='PAN-OS' AND n.key=lower(m.model))
                ON CONFLICT DO NOTHING
                RETURNING vendor,family,id,name
            )
            INSERT INTO public.device_model_names (vendor,family,model_id,name,inventory_only)
            SELECT vendor,family,id,name,false FROM models;
        END;
        $$;
        REVOKE ALL ON FUNCTION public.seed_public_panos_models(jsonb) FROM PUBLIC;
    """)


def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable. Use a fresh database.")
