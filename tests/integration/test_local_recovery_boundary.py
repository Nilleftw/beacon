"""Managed local-account recovery against explicitly disposable PostgreSQL only."""
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, insert, select, update

from fortiwatch.db import AuditEvent, AuthSession, ManagedLocalAccount, Tenant
from fortiwatch.local_auth import hash_password, verify_password
from fortiwatch.local_recovery import (
    LOCAL,
    LocalRecoveryChallenge,
    redeem_reset,
    request_reset,
    start_enrollment,
    verify_enrollment,
)

pytestmark = pytest.mark.integration
OLD = "disposable-original-password"
NEW = "disposable-different-password"
ORIGIN = "https://fortiwatch.example.test"
ADDRESS = "recovery@example.test"


@pytest.fixture
def accounts():
    url = os.environ.get("FORTIWATCH_DISPOSABLE_RECOVERY_DATABASE_URL")
    if not url:
        pytest.skip("disposable recovery PostgreSQL not configured")
    engine = create_engine(url, hide_parameters=True)
    tenant, principal, other, directory = (uuid4() for _ in range(4))
    username = "fixture-" + principal.hex
    with engine.begin() as conn:
        conn.execute(insert(Tenant).values(id=tenant, name=username))
        for identity in (principal, other):
            conn.execute(insert(ManagedLocalAccount).values(
                principal_id=identity, username="fixture-" + identity.hex,
                password_hash=hash_password(OLD), roles=["viewer"],
            ))
        for identity, tag in ((principal, LOCAL), (principal, directory), (other, LOCAL)):
            conn.execute(insert(AuthSession).values(
                id_hash=uuid4().hex, csrf_hash=uuid4().hex,
                principal_id=identity, entra_tenant_id=tag, expires_at=datetime.now(UTC) + timedelta(hours=1),
            ))
    try:
        yield engine, tenant, principal, other, directory, username
    finally:
        engine.dispose()


def _enroll(conn, tenant, principal):
    proof = start_enrollment(conn, principal=principal, current_password=OLD, email=ADDRESS,
                             configured_origin=ORIGIN)
    assert proof.address == ADDRESS
    assert proof.link.startswith(ORIGIN + "/#/local-recovery/verify/")
    assert ADDRESS not in repr(proof) and proof.link not in repr(proof)
    token = proof.link.rsplit("/", 1)[1]
    assert verify_enrollment(conn, principal=principal, token=token, tenant=tenant)
    assert not verify_enrollment(conn, principal=principal, token=token, tenant=tenant)
    return token


def test_private_enrollment_requires_proof_and_rejects_another_identity(accounts):
    engine, tenant, principal, other, _, username = accounts
    with engine.begin() as conn:
        assert request_reset(conn, username=username, configured_origin=ORIGIN) is None
        assert request_reset(conn, username="unknown-user", configured_origin=ORIGIN) is None
        assert start_enrollment(conn, principal=principal, current_password=NEW, email=ADDRESS,
                                configured_origin=ORIGIN) is None
        with pytest.raises(ValueError, match="configured HTTPS origin"):
            start_enrollment(conn, principal=principal, current_password=OLD, email=ADDRESS,
                             configured_origin="https://attacker.example.test@trusted.example.test")
        proof = start_enrollment(conn, principal=principal, current_password=OLD, email=ADDRESS,
                                 configured_origin=ORIGIN)
        token = proof.link.rsplit("/", 1)[1]
        stored = conn.scalar(select(LocalRecoveryChallenge.digest).where(
            LocalRecoveryChallenge.principal_id == principal,
        ))
        assert token != stored and len(stored) == 64
        assert not verify_enrollment(conn, principal=other, token=token, tenant=tenant)
        assert not redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        assert verify_enrollment(conn, principal=principal, token=token, tenant=tenant)


def test_one_concurrent_redemption_preserves_unrelated_access(accounts):
    engine, tenant, principal, other, directory, username = accounts
    with engine.begin() as conn:
        _enroll(conn, tenant, principal)
        proof = request_reset(conn, username=username.upper(), configured_origin=ORIGIN)
        assert request_reset(conn, username=username, configured_origin=ORIGIN) is None
        token = proof.link.rsplit("/", 1)[1]
        assert not redeem_reset(conn, token=token, new_password=OLD, tenant=tenant)

    def try_redeem():
        with engine.begin() as conn:
            return redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: try_redeem(), range(2))) == [False, True]

    with engine.begin() as conn:
        assert not redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        account = conn.execute(select(ManagedLocalAccount.password_hash, ManagedLocalAccount.roles).where(
            ManagedLocalAccount.principal_id == principal,
        )).one()
        assert verify_password(NEW, account.password_hash)
        assert not verify_password(OLD, account.password_hash)
        assert account.roles == ["viewer"]
        sessions = conn.execute(select(AuthSession.principal_id, AuthSession.entra_tenant_id).where(
            AuthSession.principal_id.in_([principal, other]),
        )).all()
        assert set(sessions) == {(principal, directory), (other, LOCAL)}
        assert set(conn.scalars(select(AuditEvent.action).where(AuditEvent.object_id == principal))) == {
            "ACCOUNT_RECOVERY_EMAIL_VERIFIED", "ACCOUNT_PASSWORD_RECOVERED",
        }


def test_password_change_expiry_and_blocked_account_invalidate_links(accounts):
    engine, tenant, principal, _, _, username = accounts
    with engine.begin() as conn:
        _enroll(conn, tenant, principal)
        token = request_reset(conn, username=username, configured_origin=ORIGIN).link.rsplit("/", 1)[1]
        conn.execute(update(LocalRecoveryChallenge).where(LocalRecoveryChallenge.principal_id == principal)
                     .values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        assert not redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        token = request_reset(conn, username=username, configured_origin=ORIGIN).link.rsplit("/", 1)[1]
        conn.execute(update(ManagedLocalAccount).where(ManagedLocalAccount.principal_id == principal)
                     .values(password_hash=hash_password(OLD)))
        assert not redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        token = request_reset(conn, username=username, configured_origin=ORIGIN).link.rsplit("/", 1)[1]
        conn.execute(update(ManagedLocalAccount).where(ManagedLocalAccount.principal_id == principal)
                     .values(blocked_at=datetime.now(UTC)))
        assert not redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        assert request_reset(conn, username=username, configured_origin=ORIGIN) is None
