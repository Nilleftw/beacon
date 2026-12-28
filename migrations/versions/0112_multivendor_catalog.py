"""Public UniFi and Junos catalog scopes; retain existing evidence."""

import json

from alembic import op
from sqlalchemy import text

PRODUCT_ALIASES = dict.fromkeys(
    (
        "cloud gateways",
        "dream machines",
        "dream routers",
        "dream wall",
        "ef-core",
        "efg",
        "enterprise firewall core",
        "enterprise fortress gateway",
        "envr",
        "envr-core",
        "express",
        "express 7",
        "ucg-fiber",
        "ucg-industrial",
        "ucg-max",
        "ucg-ultra",
        "udm",
        "udm-beast",
        "udm-pro",
        "udm-pro-max",
        "udm-se",
        "udr",
        "udr-5g-max",
        "udr7",
        "udw",
        "unas-2",
        "unas-4",
        "unas-pro",
        "unas-pro-4",
        "unas-pro-8",
        "unvr",
        "unvr-g2",
        "unvr-g2-pro",
        "unvr-instant",
        "unvr-pro",
        "ux",
        "ux7",
    ),
    "unifi os",
)

revision = "0112_multivendor_catalog"
down_revision = "0111_public_vendor_catalog"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE vendor_catalog_snapshots DROP CONSTRAINT vendor_catalog_snapshots_vendor_check;
        ALTER TABLE vendor_catalog_snapshots ADD CHECK (vendor IN ('palo_alto','ubiquiti','juniper'));
        CREATE FUNCTION public.seed_public_network_models(v text, f text, names jsonb)
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, public AS $$
        BEGIN
            IF NOT ((v='ubiquiti' AND f IN
                      ('UniFi OS','UniFi Access Points','UniFi Switches','UniFi Gateways'))
                  OR (v='juniper' AND f IN ('Junos OS','Junos OS Evolved'))) THEN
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
        REVOKE ALL ON FUNCTION public.seed_public_network_models(text,text,jsonb) FROM PUBLIC;
    """)
    # Keep prior identities and add new canonical scope for already-retained
    # CVE List revisions, so existing observations are not silently excluded.
    conn = op.get_bind()
    for row in conn.execute(
        text("""
        SELECT s.vendor_advisory_id,s.revision_sha256,s.products
        FROM advisory_product_scopes s JOIN advisory_revisions r
        ON (s.vendor,s.vendor_advisory_id,s.revision_sha256) =
           (r.vendor,r.vendor_advisory_id,r.content_sha256)
        WHERE s.vendor='ubiquiti' AND r.source_url LIKE 'https://www.cve.org/CVERecord?id=%'
    """)
    ).mappings():
        products = set(row["products"])
        products.update(PRODUCT_ALIASES.get(p, p) for p in list(products))
        conn.execute(
            text("""
            UPDATE advisory_product_scopes SET products=CAST(:products AS jsonb)
            WHERE vendor='ubiquiti' AND vendor_advisory_id=:id AND revision_sha256=:rev
        """),
            {
                "products": json.dumps(sorted(products)),
                "id": row["vendor_advisory_id"],
                "rev": row["revision_sha256"],
            },
        )


def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable. Use a fresh database.")
