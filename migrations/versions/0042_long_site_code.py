"""Preserve upstream CMDB Site IDs up to 64 characters."""

import sqlalchemy as sa
from alembic import op

revision = "0042_long_site_code"
down_revision = "0041_site_code"
branch_labels = None
depends_on = None


def _resize(old: int, new: int) -> None:
    op.drop_constraint("ck_site_code_format", "sites", type_="check")
    op.alter_column("sites", "site_code", existing_type=sa.String(old), type_=sa.String(new))
    op.create_check_constraint(
        "ck_site_code_format", "sites",
        "site_code IS NULL OR site_code COLLATE \"C\" ~ '^[A-Z0-9]{1," + str(new) + "}$'",
    )


def upgrade() -> None:
    _resize(7, 64)


def downgrade() -> None:
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM sites WHERE length(site_code) > 7)")):
        raise RuntimeError("Preserve long Site IDs before downgrading.")
    _resize(64, 7)
