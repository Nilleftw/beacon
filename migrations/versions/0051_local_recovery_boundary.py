"""Stage managed-local verified recovery storage without exposing an application route."""
import sqlalchemy as sa
from alembic import op

revision = "0051_local_recovery_boundary"
down_revision = "0050_smtp_test_outbox"
branch_labels = None
depends_on = None

FOREIGN = "managed_local_accounts.principal_id"
AUDIT_CHECK = (
    "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
    "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
    "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', 'SITE_REMOVED', "
    "'ASSET_REMOVED', 'ASSET_CUSTOMER_CHANGED', 'CUSTOMER_CREATED', 'CUSTOMER_RENAMED', "
    "'SITE_DECOMMISSIONED', 'SITE_DELETED', 'CUSTOMER_RETIRED', 'CUSTOMER_RESTORED', "
    "'CUSTOMER_REMOVED', 'SITE_ID_CHANGED', 'ACCOUNT_CREATED', 'ACCOUNT_BLOCKED', "
    "'ACCOUNT_PASSWORD_RESET', 'ACCOUNT_PASSWORD_CHANGED', 'ACCOUNT_ROLES_CHANGED', "
    "'ACCOUNT_ROLE_CREATED', 'DEVICE_MODEL_ADDED', 'DEVICE_MODEL_RENAMED', "
    "'DEVICE_MODEL_REPLACED', 'DEVICE_MODEL_REMOVED', 'DEVICE_MODEL_CORRECTED', "
    "'ACCOUNT_RECOVERY_EMAIL_VERIFIED', 'ACCOUNT_PASSWORD_RECOVERED')"
)


def upgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", AUDIT_CHECK)
    op.create_table(
        "local_recovery_addresses",
        sa.Column("principal_id", sa.Uuid(), sa.ForeignKey(FOREIGN, ondelete="CASCADE"), primary_key=True),
        sa.Column("verified_email", sa.String(254)),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "(verified_email IS NULL) = (verified_at IS NULL)", name="recovery_verified_shape",
        ),
    )
    op.create_table(
        "local_recovery_challenges",
        sa.Column("principal_id", sa.Uuid(), sa.ForeignKey(FOREIGN, ondelete="CASCADE"), primary_key=True),
        sa.Column("purpose", sa.String(6), primary_key=True),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("digest", sa.String(64), unique=True, nullable=False),
        sa.Column("credential_stamp", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("purpose IN ('verify', 'reset')", name="recovery_challenge_purpose"),
    )


def downgrade() -> None:
    # Preserve the widened audit check and historical rows on downgrade.
    # Rollback drops enrollments/challenges but leaves current passwords intact.
    op.drop_table("local_recovery_challenges")
    op.drop_table("local_recovery_addresses")
