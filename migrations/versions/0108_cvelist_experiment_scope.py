"""Explicit network vendor identities for the isolated CVE List experiment."""

from alembic import op

revision = "0108_cvelist_experiment_scope"
down_revision = "0107_beacon_namespace"
branch_labels = None
depends_on = None

VENDORS = ("'fortinet', 'cisco', 'microsoft', 'juniper', 'palo_alto', 'ubiquiti', "
           "'mikrotik', 'netgate', 'extreme', 'clavister', 'hpe'")


def upgrade() -> None:
    op.drop_constraint("ck_scope_indexed_vendor", "advisory_product_scopes", type_="check")
    op.create_check_constraint("ck_scope_indexed_vendor", "advisory_product_scopes", f"vendor IN ({VENDORS})")
    op.drop_constraint("ck_ingestion_source", "ingestion_runs", type_="check")
    op.create_check_constraint(
        "ck_ingestion_source",
        "ingestion_runs",
        "source IN ('FORTINET_CURRENT_RSS', 'CISCO_IOS_XE', 'FORTINET_HISTORY', 'MSRC', 'CVE_LIST_LAB')",
    )


def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable; use a fresh database.")
