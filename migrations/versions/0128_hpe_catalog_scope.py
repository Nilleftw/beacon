"""Add verified HPE AOS-CX catalog scope and exact switch model identities."""
from alembic import op

revision = "0128_hpe_catalog_scope"
down_revision = "0127_hpe_aos_s_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE public.vendor_catalog_snapshots DROP CONSTRAINT vendor_catalog_snapshots_vendor_check;
        ALTER TABLE public.vendor_catalog_snapshots ADD CHECK
            (vendor IN ('palo_alto','ubiquiti','juniper','mikrotik','netgate','hpe'));
        CREATE OR REPLACE FUNCTION public.seed_public_network_models(v text, f text, names jsonb)
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, public AS $$
        BEGIN
            IF NOT ((v='ubiquiti' AND f IN
                      ('UniFi OS','UniFi Access Points','UniFi Switches','UniFi Gateways',
                       'UniFi Protect Cameras','EdgeRouter'))
                  OR (v='juniper' AND f IN ('Junos OS','Junos OS Evolved'))
                  OR (v='mikrotik' AND f='RouterOS')
                  OR (v='netgate' AND f='pfSense Plus')
                  OR (v='hpe' AND f='AOS-CX')) THEN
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
                   OR (v='hpe' AND model NOT IN
                       ('JL658A','JL659A','JL665A','JL666A','JL667A','JL668A','JL741A',
                        'R0X24A','R0X25A','R0X26A','R0X27A','R8S89A','R8S90A','R8S91A',
                        'R8S92A','S0E91A','S0E92A','S0E93A','S0F99A','S0G00A','S0G01A',
                        'S0G03A','S0G04A','S0G05A','S0G06A','S0G95A','S0G96A','S0G97A',
                        'S0G98A','S0X44A','S3L75A','S3L76A','S3L77A','S4P41A','S4P42A',
                        'S4P43A','S4P44A','S4P45A','S4P46A','S4P47A','S4P48A','S6X58A',
                        'S6X59A','S6X60A','S7K41A','S7K42A','S7K43A'))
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
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
