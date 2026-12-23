"""Tenant-scoped immutable analyst workflow events.

Revision ID: 0004_workflow_events
Revises: 0003_tenant_findings
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_workflow_events"
down_revision = "0003_tenant_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "workflow_events",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("vendor", sa.String(40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(64), nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("revision_sha256", sa.String(64), nullable=False),
        sa.Column("asset_fingerprint", sa.String(64), nullable=False),
        sa.Column("ticket_reference", sa.String(200), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("state IN ('INVESTIGATING', 'PLANNED', 'RESOLVED', "
                           "'ACCEPTED_RISK', 'NOT_APPLICABLE')", name="ck_workflow_state"),
        sa.CheckConstraint("length(reason) BETWEEN 1 AND 2000", name="ck_workflow_reason"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            ["findings.tenant_id", "findings.asset_id", "findings.vendor", "findings.vendor_advisory_id"],
            name="fk_workflow_finding_in_tenant",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id"),
    )
    op.execute("ALTER TABLE workflow_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE workflow_events FORCE ROW LEVEL SECURITY")
    predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
    op.execute("CREATE POLICY workflow_events_tenant_scope ON workflow_events "
               f"USING ({predicate}) WITH CHECK ({predicate})")
    op.execute("""
        CREATE TRIGGER workflow_events_immutable
        BEFORE UPDATE OR DELETE ON workflow_events
        FOR EACH ROW EXECUTE FUNCTION reject_evaluation_history_mutation();
    """)


def downgrade() -> None:
    op.drop_table("workflow_events")
