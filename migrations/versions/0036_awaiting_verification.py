"""Record an awaiting-verification decision without completing the finding."""
import sqlalchemy as sa
from alembic import op

revision = "0036_awaiting_verification"
down_revision = "0035_external_asset_id"
branch_labels = None
depends_on = None

_STATES = "'INVESTIGATING', 'PLANNED', 'RESOLVED', 'ACCEPTED_RISK', 'NOT_APPLICABLE'"


def upgrade() -> None:
    op.drop_constraint("ck_workflow_state", "workflow_events", type_="check")
    op.create_check_constraint(
        "ck_workflow_state", "workflow_events", f"state IN ({_STATES}, 'AWAITING_VERIFICATION')",
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(
        "SELECT EXISTS (SELECT 1 FROM workflow_events WHERE state = 'AWAITING_VERIFICATION')"
    )):
        raise RuntimeError("Preserve recorded verification decisions before downgrading.")
    op.drop_constraint("ck_workflow_state", "workflow_events", type_="check")
    op.create_check_constraint("ck_workflow_state", "workflow_events", f"state IN ({_STATES})")
