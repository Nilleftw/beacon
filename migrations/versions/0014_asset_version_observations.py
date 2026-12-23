"""Immutable manual version observations and audit action.

Revision ID: 0014_asset_version_observations
Revises: 0013_msp_grants
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0014_asset_version_observations"
down_revision = "0013_msp_grants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "asset_observations",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("old_version", sa.String(80), nullable=False),
        sa.Column("new_version", sa.String(80), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("source = 'MANUAL'", name="ck_asset_observation_source"),
        sa.ForeignKeyConstraint(["tenant_id", "asset_id"], ["assets.tenant_id", "assets.id"],
                                name="fk_asset_observation_asset_in_tenant"),
        sa.PrimaryKeyConstraint("tenant_id", "id"),
    )
    op.execute("ALTER TABLE asset_observations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE asset_observations FORCE ROW LEVEL SECURITY")
    predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
    op.execute("CREATE POLICY asset_observations_tenant_scope ON asset_observations "
               f"USING ({predicate}) WITH CHECK ({predicate})")
    op.execute("CREATE TRIGGER asset_observations_immutable BEFORE UPDATE OR DELETE "
               "ON asset_observations FOR EACH ROW EXECUTE FUNCTION reject_evaluation_history_mutation()")
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
                               "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', "
                               "'LOGIN_SUCCEEDED', 'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', "
                               "'NOTIFICATION_DELIVERED', 'NOTIFICATION_FAILED', "
                               "'ASSET_VERSION_CHANGED')")


def downgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
                               "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', "
                               "'LOGIN_SUCCEEDED', 'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', "
                               "'NOTIFICATION_DELIVERED', 'NOTIFICATION_FAILED')")
    op.drop_table("asset_observations")
