"""Tenant-scoped notification outbox without external delivery.

Revision ID: 0005_notification_outbox
Revises: 0004_workflow_events
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005_notification_outbox"
down_revision = "0004_workflow_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "notification_outbox",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("vendor", sa.String(40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(64), nullable=False),
        sa.Column("event_type", sa.String(30), nullable=False),
        sa.Column("revision_sha256", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="PENDING"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("event_type IN ('NEW_AFFECTED')", name="ck_outbox_event_type"),
        sa.CheckConstraint("status IN ('PENDING', 'DELIVERED', 'FAILED')", name="ck_outbox_status"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            ["findings.tenant_id", "findings.asset_id", "findings.vendor", "findings.vendor_advisory_id"],
            name="fk_outbox_finding_in_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_outbox_revision",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id"),
        sa.UniqueConstraint(
            "tenant_id", "asset_id", "vendor", "vendor_advisory_id",
            "event_type", "revision_sha256", name="uq_outbox_event_identity",
        ),
    )
    op.execute("ALTER TABLE notification_outbox ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE notification_outbox FORCE ROW LEVEL SECURITY")
    predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
    op.execute("CREATE POLICY notification_outbox_tenant_scope ON notification_outbox "
               f"USING ({predicate}) WITH CHECK ({predicate})")


def downgrade() -> None:
    op.drop_table("notification_outbox")
