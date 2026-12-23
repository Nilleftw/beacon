"""Immutable tenant-scoped audit events without raw customer fields.

Revision ID: 0008_audit_events
Revises: 0007_evaluation_jobs
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008_audit_events"
down_revision = "0007_evaluation_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("object_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED')",
                           name="ck_audit_action"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_audit_tenant"),
        sa.PrimaryKeyConstraint("tenant_id", "id"),
    )
    op.execute("ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_events FORCE ROW LEVEL SECURITY")
    predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
    op.execute("CREATE POLICY audit_events_tenant_scope ON audit_events "
               f"USING ({predicate}) WITH CHECK ({predicate})")
    op.execute("""
        CREATE TRIGGER audit_events_immutable
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION reject_evaluation_history_mutation();
    """)


def downgrade() -> None:
    op.drop_table("audit_events")
