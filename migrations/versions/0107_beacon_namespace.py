"""Require the canonical Beacon database identifiers.

New installations run the canonical migration chain; existing installations
are converted into an empty project using the explicit recovery workflow.
"""

from alembic import op

revision = "0107_beacon_namespace"
down_revision = "0106_login_protection"
branch_labels = None
depends_on = None

NAMESPACE_CHECK = """
DO $$
BEGIN
  IF to_regprocedure('public.beacon_check_active_asset_site()') IS NULL
      OR to_regprocedure('public.beacon_check_active_site_customer()') IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM pg_policies
          WHERE schemaname='public' AND tablename='assets'
            AND (coalesce(qual, '') || ' ' || coalesce(with_check, '')) LIKE '%beacon.tenant_id%'
      ) THEN
    RAISE EXCEPTION 'Database namespace migration required. Restore into an empty Beacon project.';
  END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(NAMESPACE_CHECK)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup to preserve data and identifiers.")
