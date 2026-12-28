"""CVE List source selection is independent of historical evidence."""
from alembic import op

revision = "0110_cve_selection"
down_revision = "0109_pan_models"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE cve_selection (
            vendor text PRIMARY KEY,
            enabled boolean NOT NULL DEFAULT false,
            available integer,
            ready boolean NOT NULL DEFAULT false
        )
    """)
    op.execute("""
        INSERT INTO cve_selection(vendor, enabled)
        SELECT v, EXISTS (SELECT FROM advisory_revisions
                          WHERE vendor=v AND source_url LIKE 'https://www.cve.org/CVERecord?id=%')
        FROM unnest(ARRAY['fortinet','cisco','palo_alto','juniper','ubiquiti','mikrotik',
                          'clavister','extreme','hpe','netgate']) AS v
    """)


def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable. Use a fresh database.")
