"""Tenant-owned findings and immutable evaluation history.

Revision ID: 0003_tenant_findings
Revises: 0002_tenant_inventory
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_tenant_findings"
down_revision = "0002_tenant_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "findings",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("vendor", sa.String(40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(64), nullable=False),
        sa.Column("latest_revision_sha256", sa.String(64), nullable=False),
        sa.Column("latest_asset_fingerprint", sa.String(64), nullable=False),
        sa.Column("match_state", sa.String(20), nullable=False),
        sa.Column("exposure_state", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_pointers", postgresql.JSONB(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("match_state IN ('AFFECTED', 'UNKNOWN')", name="ck_finding_match_state"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"], ["assets.tenant_id", "assets.id"],
            name="fk_finding_asset_in_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id"],
            ["advisories.vendor", "advisories.vendor_advisory_id"],
            name="fk_finding_advisory",
        ),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "latest_revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_finding_revision",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "asset_id", "vendor", "vendor_advisory_id"),
    )
    op.create_table(
        "evaluation_history",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("vendor", sa.String(40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(64), nullable=False),
        sa.Column("revision_sha256", sa.String(64), nullable=False),
        sa.Column("asset_fingerprint", sa.String(64), nullable=False),
        sa.Column("match_state", sa.String(20), nullable=False),
        sa.Column("exposure_state", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_pointers", postgresql.JSONB(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("match_state IN ('AFFECTED', 'UNKNOWN')", name="ck_history_match_state"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            ["findings.tenant_id", "findings.asset_id", "findings.vendor", "findings.vendor_advisory_id"],
            name="fk_evaluation_finding_in_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_evaluation_revision",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id"),
        sa.UniqueConstraint(
            "tenant_id", "asset_id", "vendor", "vendor_advisory_id",
            "revision_sha256", "asset_fingerprint", name="uq_evaluation_inputs",
        ),
    )
    for table in ("findings", "evaluation_history"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
        op.execute(f"CREATE POLICY {table}_tenant_scope ON {table} "
                   f"USING ({predicate}) WITH CHECK ({predicate})")
    op.execute("""
        CREATE FUNCTION reject_evaluation_history_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'evaluation history is immutable';
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER evaluation_history_immutable
        BEFORE UPDATE OR DELETE ON evaluation_history
        FOR EACH ROW EXECUTE FUNCTION reject_evaluation_history_mutation();
    """)


def downgrade() -> None:
    op.drop_table("evaluation_history")
    op.execute("DROP FUNCTION reject_evaluation_history_mutation()")
    op.drop_table("findings")
