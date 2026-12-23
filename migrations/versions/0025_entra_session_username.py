"""Retain the verified Entra display username in an authenticated session."""

import sqlalchemy as sa
from alembic import op

revision = "0025_entra_session_username"
down_revision = "0024_asset_software_correction"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_sessions", sa.Column("entra_username", sa.String(256), nullable=True))


def downgrade() -> None:
    op.drop_column("auth_sessions", "entra_username")
