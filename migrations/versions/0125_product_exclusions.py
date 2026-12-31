"""Allow future products with explicit current exceptions, preserving both legacy modes."""
from alembic import op

revision = "0125_product_exclusions"
down_revision = "0124_netbox_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE vendor_product_settings ADD COLUMN excluded_products text[],
        ADD CHECK (excluded_products IS NULL OR (
          products IS NULL AND cardinality(excluded_products) BETWEEN 1 AND 64
          AND array_position(excluded_products, NULL) IS NULL
        ))
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
