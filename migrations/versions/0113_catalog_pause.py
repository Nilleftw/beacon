"""Distinguish intentional catalog pause from a failed refresh."""

from alembic import op

revision = "0113_catalog_pause"
down_revision = "0112_multivendor_catalog"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE vendor_catalog_snapshots DROP CONSTRAINT vendor_catalog_snapshots_state_check;
        ALTER TABLE vendor_catalog_snapshots ADD CONSTRAINT vendor_catalog_snapshots_state_check
            CHECK (state IN ('success','failed','syncing','paused'));
    """)


def downgrade() -> None:
    raise RuntimeError("The CVE List lab is disposable. Use a fresh database.")
