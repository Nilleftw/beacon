"""Durable tenant-scoped evaluation jobs for new assets.

Revision ID: 0007_evaluation_jobs
Revises: 0006_ingestion_runs
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007_evaluation_jobs"
down_revision = "0006_ingestion_runs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evaluation_jobs",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("vendor", sa.String(40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True),
                  nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("last_error_type", sa.String(120)),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("status IN ('PENDING', 'RUNNING', 'DONE', 'FAILED')",
                           name="ck_evaluation_job_status"),
        sa.CheckConstraint("attempts BETWEEN 0 AND 3", name="ck_evaluation_job_attempts"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"], ["assets.tenant_id", "assets.id"],
            name="fk_job_asset_in_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id"],
            ["advisories.vendor", "advisories.vendor_advisory_id"],
            name="fk_job_advisory",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id"),
        sa.UniqueConstraint(
            "tenant_id", "asset_id", "vendor", "vendor_advisory_id",
            name="uq_evaluation_job_identity",
        ),
    )
    op.execute("ALTER TABLE evaluation_jobs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evaluation_jobs FORCE ROW LEVEL SECURITY")
    predicate = "tenant_id = NULLIF(current_setting('fortiwatch.tenant_id', true), '')::uuid"
    op.execute("CREATE POLICY evaluation_jobs_tenant_scope ON evaluation_jobs "
               f"USING ({predicate}) WITH CHECK ({predicate})")


def downgrade() -> None:
    op.drop_table("evaluation_jobs")
