"""Deduplicate reopened finding notices by exact asset evidence.

Revision ID: 0021_outbox_asset_fingerprint
Revises: 0020_explicit_not_affected
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0021_outbox_asset_fingerprint"
down_revision = "0020_explicit_not_affected"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("notification_outbox", sa.Column("asset_fingerprint", sa.String(64)))
    op.execute("UPDATE notification_outbox SET asset_fingerprint = repeat('0', 64)")
    op.alter_column("notification_outbox", "asset_fingerprint", nullable=False)
    op.create_check_constraint("ck_outbox_asset_fingerprint_length", "notification_outbox",
                               "length(asset_fingerprint) = 64")
    op.drop_constraint("uq_outbox_event_identity", "notification_outbox", type_="unique")
    op.create_unique_constraint("uq_outbox_event_identity", "notification_outbox", [
        "tenant_id", "asset_id", "vendor", "vendor_advisory_id", "event_type",
        "revision_sha256", "asset_fingerprint",
    ])


def downgrade() -> None:
    op.drop_constraint("uq_outbox_event_identity", "notification_outbox", type_="unique")
    op.create_unique_constraint("uq_outbox_event_identity", "notification_outbox", [
        "tenant_id", "asset_id", "vendor", "vendor_advisory_id", "event_type",
        "revision_sha256",
    ])
    op.drop_constraint("ck_outbox_asset_fingerprint_length", "notification_outbox", type_="check")
    op.drop_column("notification_outbox", "asset_fingerprint")
