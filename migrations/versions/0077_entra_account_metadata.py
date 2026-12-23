"""Retain the last verified managed Entra role and a local comment."""

import sqlalchemy as sa
from alembic import op

revision = "0077_entra_account_metadata"
down_revision = "0076_user_team_memberships"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("entra_assignment_profiles", sa.Column("last_verified_role", sa.String(20)))
    op.add_column("entra_assignment_profiles", sa.Column("comment", sa.String(80)))
    op.create_check_constraint(
        "ck_entra_profile_verified_role", "entra_assignment_profiles",
        "last_verified_role IS NULL OR last_verified_role IN ('admin', 'analyst', 'viewer')",
    )


def downgrade() -> None:
    raise RuntimeError("Refusing to discard Microsoft account metadata; restore a verified backup.")
