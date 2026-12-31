"""Opt-in AOS-CX, RouterOS and pfSense vendors; retain all prior records."""
from alembic import op

revision = "0119_network_vendors"
down_revision = "0118_archive_git"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE ingestion_runs DROP CONSTRAINT ck_ingestion_source;
        ALTER TABLE ingestion_runs ADD CONSTRAINT ck_ingestion_source CHECK (source IN
            ('FORTINET_CURRENT_RSS','CISCO_IOS_XE','FORTINET_HISTORY','MSRC','CVE_LIST_LAB','HPE_NATIVE','NETGATE_NATIVE'));
        ALTER TABLE vendor_product_settings DROP CONSTRAINT vendor_product_settings_vendor_check;
        ALTER TABLE vendor_product_settings ADD CHECK (vendor IN
            ('fortinet','cisco','microsoft','palo_alto','ubiquiti','juniper','hpe','mikrotik','netgate'));
        INSERT INTO vendor_product_settings(vendor) VALUES ('hpe'),('mikrotik'),('netgate');
        UPDATE cve_selection SET enabled=false,ready=false
        WHERE vendor IN ('hpe','mikrotik','netgate');
        ALTER TABLE vendor_catalog_snapshots DROP CONSTRAINT vendor_catalog_snapshots_vendor_check;
        ALTER TABLE vendor_catalog_snapshots ADD CHECK
            (vendor IN ('palo_alto','ubiquiti','juniper','mikrotik','netgate'));
        CREATE OR REPLACE FUNCTION public.seed_public_network_models(v text, f text, names jsonb)
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, public AS $$
        BEGIN
            IF NOT ((v='ubiquiti' AND f IN
                      ('UniFi OS','UniFi Access Points','UniFi Switches','UniFi Gateways'))
                  OR (v='juniper' AND f IN ('Junos OS','Junos OS Evolved'))
                  OR (v='mikrotik' AND f='RouterOS')) THEN
                RAISE EXCEPTION 'Invalid public model scope';
            END IF;
            IF jsonb_typeof(names) <> 'array' OR jsonb_array_length(names) > 500 THEN
                RAISE EXCEPTION 'Invalid public model catalog';
            END IF;
            IF EXISTS (
                SELECT FROM jsonb_array_elements_text(names) AS model
                WHERE model !~ '^[A-Za-z0-9][A-Za-z0-9+_.-]{0,79}$'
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
