"""Persist credential-free NetBox configuration and immutable source device identities."""
from alembic import op

revision = "0124_netbox_links"
down_revision = "0123_session_policy"
branch_labels = None
depends_on = None

ACTIONS = (
    "NETBOX_CONFIG_CHANGED", "NETBOX_CONFIG_TESTED", "NETBOX_IMPORT_COMMITTED",
    "NETBOX_WRITEBACK_REQUESTED", "NETBOX_WRITEBACK_SUCCEEDED", "NETBOX_WRITEBACK_FAILED",
)


def upgrade() -> None:
    op.execute("""
        CREATE TABLE public.netbox_configuration (
          singleton boolean PRIMARY KEY CHECK(singleton),
          connection_id uuid NOT NULL,
          origin varchar(512) NOT NULL,
          generation bigint NOT NULL CHECK(generation>0),
          firmware_field varchar(64) NOT NULL,
          tested boolean NOT NULL DEFAULT false,
          netbox_version varchar(64),
          enabled boolean NOT NULL DEFAULT false,
          writeback_enabled boolean NOT NULL DEFAULT false,
          CHECK(NOT writeback_enabled OR enabled), CHECK(NOT enabled OR tested)
        );
        CREATE TABLE public.netbox_connection_identities (
          connection_id uuid PRIMARY KEY,
          origin varchar(512) NOT NULL UNIQUE CHECK(length(origin)>0 AND origin=btrim(origin)),
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE public.netbox_asset_links (
          connection_id uuid NOT NULL REFERENCES public.netbox_connection_identities(connection_id),
          device_id bigint NOT NULL CHECK(device_id>0),
          tenant_id uuid NOT NULL REFERENCES public.tenants(id),
          asset_id uuid,
          original_asset_id uuid NOT NULL,
          source_identity jsonb NOT NULL CHECK(jsonb_typeof(source_identity)='object'),
          asset_identity jsonb NOT NULL CHECK(jsonb_typeof(asset_identity)='object'),
          baseline_firmware varchar(80) NOT NULL CHECK(length(baseline_firmware)>0),
          created_at timestamptz NOT NULL DEFAULT now(),
          PRIMARY KEY(connection_id,device_id),
          UNIQUE(tenant_id,asset_id), UNIQUE(tenant_id,original_asset_id),
          CHECK(asset_id IS NULL OR asset_id=original_asset_id),
          FOREIGN KEY(tenant_id,asset_id) REFERENCES public.assets(tenant_id,id)
              ON DELETE SET NULL (asset_id)
        );
        ALTER TABLE public.netbox_asset_links ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.netbox_asset_links FORCE ROW LEVEL SECURITY;
        CREATE POLICY netbox_asset_tenant ON public.netbox_asset_links
          USING(tenant_id=NULLIF(current_setting('beacon.tenant_id',true),'')::uuid)
          WITH CHECK(tenant_id=NULLIF(current_setting('beacon.tenant_id',true),'')::uuid);
        -- The app may detect that a positive device identity is already linked,
        -- without reading another customer's link, inventory or identifiers.
        CREATE FUNCTION public.netbox_foreign_link(p_connection uuid,p_device bigint)
          RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
          SET search_path=pg_catalog,public AS $$
          SELECT EXISTS(SELECT 1 FROM public.netbox_asset_links
              WHERE connection_id=p_connection AND device_id=p_device
              AND tenant_id<>NULLIF(current_setting('beacon.tenant_id',true),'')::uuid)
        $$;
        REVOKE ALL ON FUNCTION public.netbox_foreign_link(uuid,bigint) FROM PUBLIC;
        REVOKE ALL ON public.netbox_configuration,public.netbox_connection_identities,
          public.netbox_asset_links FROM PUBLIC;
        ALTER TABLE public.asset_observations DROP CONSTRAINT ck_asset_observation_source;
        ALTER TABLE public.asset_observations ADD CONSTRAINT ck_asset_observation_source
          CHECK(source IN ('MANUAL','NETBOX'));
    """)
    audit_values = ",".join("'" + action + "'" for action in ACTIONS)
    op.execute(f"""
        DO $audit$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action IN ({audit_values.replace("'", "''")}))', expression);
        END $audit$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading NetBox integration.")
