"""Append-only assignment changes per tenant, device, and advisory."""

import sqlalchemy as sa
from alembic import op

revision = "0066_finding_assignments"
down_revision = "0065_smtp_test_intake"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "entra_assignment_profiles",
        sa.Column("entra_tenant_id", sa.Uuid(), nullable=False),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("display_name", sa.String(256), nullable=True),
        sa.Column("account_handle", sa.String(256), nullable=True),
        sa.PrimaryKeyConstraint("entra_tenant_id", "principal_id"),
    )
    op.execute("ALTER TABLE entra_assignment_profiles ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE entra_assignment_profiles FORCE ROW LEVEL SECURITY")
    profile_scope = (
        "entra_tenant_id = NULLIF(current_setting('fortiwatch.entra_profile_tenant_id', true), '')::uuid"
    )
    op.execute("CREATE POLICY entra_assignment_profiles_tenant_scope ON entra_assignment_profiles "
               f"USING ({profile_scope}) WITH CHECK ({profile_scope})")
    op.create_table(
        "finding_assignment_events",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("vendor", sa.String(40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(64), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("actor_label", sa.String(256), nullable=False),
        sa.Column("previous_assignee_id", sa.Uuid(), nullable=True),
        sa.Column("previous_label", sa.String(256), nullable=True),
        sa.Column("assignee_id", sa.Uuid(), nullable=True),
        sa.Column("assignee_label", sa.String(256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("tenant_id", "asset_id", "vendor", "vendor_advisory_id", "revision"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_assignment_tenant"),
        sa.CheckConstraint("revision > 0", name="ck_assignment_revision"),
        sa.CheckConstraint("(assignee_id IS NULL) = (assignee_label IS NULL)", name="ck_assignment_assignee"),
        sa.CheckConstraint("(previous_assignee_id IS NULL) = (previous_label IS NULL)",
                           name="ck_assignment_previous"),
        sa.CheckConstraint("previous_assignee_id IS DISTINCT FROM assignee_id", name="ck_assignment_changed"),
    )
    op.create_index(
        "ix_finding_assignment_events_assignee", "finding_assignment_events",
        ["tenant_id", "assignee_id", "asset_id", "vendor", "vendor_advisory_id", "revision"],
        postgresql_where=sa.text("assignee_id IS NOT NULL"),
    )
    op.execute("ALTER TABLE finding_assignment_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE finding_assignment_events FORCE ROW LEVEL SECURITY")
    predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
    op.execute("CREATE POLICY finding_assignment_events_tenant_scope ON finding_assignment_events "
               f"USING ({predicate}) WITH CHECK ({predicate})")
    op.execute("""
        CREATE TRIGGER finding_assignment_events_immutable
        BEFORE UPDATE OR DELETE ON finding_assignment_events
        FOR EACH ROW EXECUTE FUNCTION reject_evaluation_history_mutation();
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE finding_assignment_events NO FORCE ROW LEVEL SECURITY")
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM finding_assignment_events)")):
        raise RuntimeError("Preserve finding assignment history before downgrading.")
    op.drop_table("finding_assignment_events")
    op.drop_table("entra_assignment_profiles")
