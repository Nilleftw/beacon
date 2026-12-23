"""Allow exact vendor known-not-affected software assessments.

Revision ID: 0020_explicit_not_affected
Revises: 0019_advisory_descriptions
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0020_explicit_not_affected"
down_revision = "0019_advisory_descriptions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_finding_match_state", "findings", type_="check")
    op.create_check_constraint(
        "ck_finding_match_state", "findings",
        "match_state IN ('AFFECTED', 'NOT_AFFECTED', 'UNKNOWN')",
    )
    op.drop_constraint("ck_history_match_state", "evaluation_history", type_="check")
    op.create_check_constraint(
        "ck_history_match_state", "evaluation_history",
        "match_state IN ('AFFECTED', 'NOT_AFFECTED', 'UNKNOWN')",
    )


def downgrade() -> None:
    for table in ("findings", "evaluation_history"):
        if op.get_bind().execute(sa.text(
            f"SELECT 1 FROM {table} WHERE match_state = 'NOT_AFFECTED' LIMIT 1"
        )).scalar() is not None:
            raise RuntimeError("cannot downgrade while NOT_AFFECTED assessments exist")
    op.drop_constraint("ck_history_match_state", "evaluation_history", type_="check")
    op.create_check_constraint(
        "ck_history_match_state", "evaluation_history",
        "match_state IN ('AFFECTED', 'UNKNOWN')",
    )
    op.drop_constraint("ck_finding_match_state", "findings", type_="check")
    op.create_check_constraint(
        "ck_finding_match_state", "findings",
        "match_state IN ('AFFECTED', 'UNKNOWN')",
    )
