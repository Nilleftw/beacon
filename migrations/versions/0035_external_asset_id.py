"""Store optional external IDs scoped to the owning workspace."""
import sqlalchemy as sa
from alembic import op

revision = "0035_external_asset_id"
down_revision = "0034_asset_customer_label"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("external_id", sa.String(120), nullable=True))
    op.create_unique_constraint("uq_asset_external_id_in_tenant", "assets", ["tenant_id", "external_id"])


def downgrade() -> None:
    # Do not silently drop IDs already attached to assets.
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM assets WHERE external_id IS NOT NULL)")):
        raise RuntimeError("External asset IDs exist; preserve them before downgrading.")
    op.drop_constraint("uq_asset_external_id_in_tenant", "assets", type_="unique")
    op.drop_column("assets", "external_id")
