"""Extend narrow public model seeding to reviewed Ubiquiti hardware."""
from alembic import op

revision = "0126_ubiquiti_catalog_scope"
down_revision = "0125_product_exclusions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE OR REPLACE FUNCTION public.seed_public_network_models(v text, f text, names jsonb)
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, public AS $$
        BEGIN
            IF NOT ((v='ubiquiti' AND f IN
                      ('UniFi OS','UniFi Access Points','UniFi Switches','UniFi Gateways',
                       'UniFi Protect Cameras','EdgeRouter'))
                  OR (v='juniper' AND f IN ('Junos OS','Junos OS Evolved'))
                  OR (v='mikrotik' AND f='RouterOS')
                  OR (v='netgate' AND f='pfSense Plus')) THEN
                RAISE EXCEPTION 'Invalid public model scope';
            END IF;
            IF jsonb_typeof(names) <> 'array' OR jsonb_array_length(names) > 500 THEN
                RAISE EXCEPTION 'Invalid public model catalog';
            END IF;
            IF EXISTS (
                SELECT FROM jsonb_array_elements_text(names) AS model
                WHERE (v<>'netgate' AND model !~ '^[A-Za-z0-9][A-Za-z0-9+_.-]{0,79}$')
                   OR (v='ubiquiti' AND f='EdgeRouter' AND model NOT IN
                       ('ER-X','ER-X-SFP','EP-R6','ER-10X'))
                   OR (v='netgate' AND model NOT IN
                       ('Netgate 1100','Netgate 1537 1U','Netgate 1541 1U','Netgate 2100','Netgate 3100',
                        'Netgate 4100','Netgate 4200','Netgate 5100','Netgate 5200','Netgate 6100',
                        'Netgate 7100 1U','Netgate 7100 DT','Netgate 8200','Netgate 8300'))
            ) THEN RAISE EXCEPTION 'Invalid public model name'; END IF;
            PERFORM pg_advisory_xact_lock(1180126531,1128354865);
            WITH models AS (
                INSERT INTO public.device_models (vendor, family, id, name, inventory_only)
                SELECT v, f, gen_random_uuid(), model, false
                FROM (SELECT DISTINCT ON (lower(model)) model FROM
                    jsonb_array_elements_text(names) AS model ORDER BY lower(model),model) m
                WHERE NOT EXISTS (SELECT FROM public.device_model_names n
                    WHERE n.vendor=v AND n.family=f AND n.key=lower(m.model))
                ON CONFLICT DO NOTHING
                RETURNING vendor,family,id,name
            )
            INSERT INTO public.device_model_names (vendor,family,model_id,name,inventory_only)
            SELECT vendor,family,id,name,false FROM models;
        END;
        $$;
        -- Refresh the existing shared catalog only for all/future selections.
        -- Do not advance the archive product generation or remove old evidence.
        UPDATE public.vendor_catalog_snapshots AS c
        SET attempted_at=now()-interval '8 days'
        FROM public.cve_selection AS s, public.vendor_product_settings AS p
        WHERE c.vendor='ubiquiti' AND s.vendor=c.vendor AND p.vendor=c.vendor
          AND s.enabled AND p.products IS NULL AND c.state<>'syncing';
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
