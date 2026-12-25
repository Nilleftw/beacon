"""Allow exact Microsoft product scopes and MSRC ingestion history."""

from alembic import op

revision = "0083_windows"
down_revision = "0079_feature_permissions"
branch_labels = None
depends_on = None


def constraints(enabled: bool) -> None:
    for table, name, column, values, extra in (
        ("advisory_product_scopes", "ck_scope_indexed_vendor", "vendor",
         "'fortinet', 'cisco'", "'microsoft'"),
        ("ingestion_runs", "ck_ingestion_source", "source",
         "'FORTINET_CURRENT_RSS', 'CISCO_IOS_XE', 'FORTINET_HISTORY'", "'MSRC'"),
    ):
        op.drop_constraint(name, table, type_="check")
        allowed = values + (", " + extra if enabled else "")
        op.create_check_constraint(name, table, f"{column} IN ({allowed})")


def upgrade() -> None:
    constraints(True)
    op.execute("""CREATE TABLE msrc_requests (
        singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
        month varchar(8) NOT NULL,
        requested_at timestamptz NOT NULL DEFAULT now(),
        lease_id uuid,
        lease_until timestamptz,
        CHECK ((lease_id IS NULL) = (lease_until IS NULL))
    )""")
    op.execute("""CREATE TABLE msrc_settings (
        singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
        automatic_enabled boolean NOT NULL DEFAULT false
    )""")
    op.execute("INSERT INTO msrc_settings DEFAULT VALUES")


def downgrade() -> None:
    # Refuse to silently discard retained evidence.
    constraints(False)
    op.drop_table("msrc_requests")
    op.drop_table("msrc_settings")
