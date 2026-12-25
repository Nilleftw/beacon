"""Renew managed Entra roles with encrypted confidential OAuth credentials."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0098_entra_session_renewal"
down_revision = "0097_assignment_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for name, datatype in (
        ("entra_refresh_ciphertext", sa.LargeBinary()),
        ("entra_idle_expires_at", sa.DateTime(timezone=True)),
        ("entra_role_expires_at", sa.DateTime(timezone=True)),
        ("entra_refresh_after", sa.DateTime(timezone=True)),
        ("entra_refresh_claim", postgresql.UUID(as_uuid=True)),
    ):
        op.add_column("auth_sessions", sa.Column(name, datatype))
    op.create_check_constraint("ck_entra_session_renewal", "auth_sessions", """
        (entra_refresh_ciphertext IS NULL AND entra_idle_expires_at IS NULL
          AND entra_role_expires_at IS NULL AND entra_refresh_after IS NULL AND entra_refresh_claim IS NULL)
        OR (entra_refresh_ciphertext IS NOT NULL AND entra_app_role IS NOT NULL
          AND absolute_expires_at IS NOT NULL AND entra_idle_expires_at IS NOT NULL
          AND entra_role_expires_at IS NOT NULL AND entra_refresh_after IS NOT NULL
          AND expires_at <= entra_role_expires_at AND expires_at <= entra_idle_expires_at
          AND entra_role_expires_at <= absolute_expires_at AND entra_idle_expires_at <= absolute_expires_at)
    """)
    op.execute("""
    CREATE FUNCTION public.prune_expired_auth_sessions() RETURNS bigint
    LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
      WITH expired AS (
        SELECT id_hash FROM public.auth_sessions
        WHERE least(coalesce(entra_idle_expires_at,expires_at),absolute_expires_at)<=clock_timestamp()
        ORDER BY expires_at LIMIT 500 FOR UPDATE SKIP LOCKED
      ), removed AS (
        DELETE FROM public.auth_sessions s USING expired e WHERE s.id_hash=e.id_hash RETURNING s.id_hash
      ) SELECT count(*) FROM removed
    $$;
    REVOKE ALL ON FUNCTION public.prune_expired_auth_sessions() FROM PUBLIC;
    """)


def downgrade() -> None:
    # Never restore an active refresh credential into an older session implementation.
    op.execute("DELETE FROM public.auth_sessions WHERE entra_refresh_ciphertext IS NOT NULL")
    op.execute("DROP FUNCTION public.prune_expired_auth_sessions()")
    op.drop_constraint("ck_entra_session_renewal", "auth_sessions", type_="check")
    for name in ("entra_refresh_claim", "entra_refresh_after", "entra_role_expires_at",
                 "entra_idle_expires_at", "entra_refresh_ciphertext"):
        op.drop_column("auth_sessions", name)
