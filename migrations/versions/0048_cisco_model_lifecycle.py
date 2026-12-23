"""Delay Cisco model lifecycle resolution for newly added catalogue records."""
import sqlalchemy as sa
from alembic import op

revision = "0048_cisco_model_lifecycle"
down_revision = "0047_device_model_corrections"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.add_column(
        "device_models",
        sa.Column("lifecycle_lookup_after", sa.DateTime(timezone=True), nullable=True),
    )
    op.alter_column(
        "device_models",
        "lifecycle_lookup_after",
        server_default=sa.text("now() + interval '15 minutes'"),
    )


def downgrade() -> None:
    op.drop_column("device_models", "lifecycle_lookup_after")
