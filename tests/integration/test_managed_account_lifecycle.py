"""Managed local account lifecycle against the restricted synthetic production app."""

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text
from sqlalchemy.exc import IntegrityError
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.api import ProductionApiSettings
from fortiwatch.db import AuthSession, ManagedLocalAccount, MspGrant
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.local_recovery import redeem_reset, request_reset, start_enrollment, verify_enrollment
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
ORIGIN = "https://managed-lifecycle.example.test"
PASSWORD = "synthetic-managed-original-password"
ACCOUNTS = "/api/system/accounts"


def test_unblock_and_remove_preserve_history_and_revoke_local_access(tenant_context):  # noqa: F811
    owner, app, tenant, _, operator, _ = tenant_context
    target, managed_operator, setup = uuid4(), uuid4(), uuid4()
    member_name = f"lab-user-{target.hex[:10]}"
    self_name = f"lab-admin-{managed_operator.hex[:10]}"
    setup_name = f"lab-setup-{setup.hex[:10]}"
    config = LocalAuthSettings(
        ORIGIN, "synthetic-local-lifecycle-session-key", "operator-manage", hash_password(PASSWORD),
        operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], config, True)
    expires = datetime.now(UTC) + timedelta(hours=5)
    email = "synthetic-recovery@example.test"
    entra_id = "synthetic-entra-session"
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        for principal, username, role, temporary in (
            (target, member_name, "technician", None), (managed_operator, self_name, "operator", None),
            (setup, setup_name, "viewer", expires),
        ):
            conn.execute(insert(ManagedLocalAccount).values(
                principal_id=principal, username=username, password_hash=config.password_hash,
                roles=[role], temporary_until=temporary,
            ))
        # Synthetic safety fixture: a session from Entra is not the local account being managed.
        conn.execute(insert(AuthSession).values(
            id_hash=entra_id, csrf_hash="fixture", principal_id=target, entra_tenant_id=uuid4(),
            selected_customer_tenant_id=tenant, expires_at=expires,
        ))
    path = f"{ACCOUNTS}/{target}"
    def client():
        return TestClient(create_production_app(settings), base_url=ORIGIN)

    def signin(browser, username):
        return browser.post("/auth/local/login", headers={"Origin": ORIGIN},
                            json={"username": username, "password": PASSWORD})

    def csrf(browser):
        return {"Origin": ORIGIN, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    def fresh_reset(conn):
        result = request_reset(conn, username=member_name, configured_origin=ORIGIN)
        assert result is not None
        return result.link.rsplit("/", 1)[1]

    with client() as admin, client() as member, client() as self_session:
        assert signin(admin, config.username).status_code == 204
        assert signin(member, member_name).status_code == 204
        assert signin(self_session, self_name).status_code == 204
        assert next(row for row in self_session.get(ACCOUNTS).json()["items"]
                    if row["username"] == self_name)["is_self"]
        for action in ("block", "remove"):
            response = self_session.post(f"{ACCOUNTS}/{managed_operator}/{action}",
                                         headers=csrf(self_session), json={"username": self_name})
            assert response.status_code == 409
        for action in ("block", "unblock", "remove"):
            response = admin.post(f"{ACCOUNTS}/{operator.id}/{action}", headers=csrf(admin),
                                  json={"username": config.username})
            assert response.status_code == 409
        assert member.post(path + "/remove", headers=csrf(member), json={"username": member_name}) \
            .status_code == 403
        assert admin.post(path + "/remove", json={"username": member_name}).status_code == 403
        assert admin.post(path + "/remove", headers=csrf(admin), json={"username": "wrong-name"}) \
            .status_code == 422
        assert admin.post(path + "/unblock", headers=csrf(admin)).status_code == 409
        with owner.begin() as conn:
            proof = start_enrollment(conn, principal=target, current_password=PASSWORD, email=email,
                                     configured_origin=ORIGIN)
            assert proof is not None
            verify_token = proof.link.rsplit("/", 1)[1]
            assert verify_enrollment(conn, principal=target, token=verify_token, tenant=tenant)
            old_reset = fresh_reset(conn)
        assert admin.post(path + "/block", headers=csrf(admin)).status_code == 204
        assert not member.get("/auth/session").json()["authenticated"]
        assert admin.post(path + "/unblock", headers=csrf(admin)).status_code == 204
        assert not member.get("/auth/session").json()["authenticated"]
        assert signin(member, member_name).status_code == 204
        with owner.begin() as conn:
            assert not redeem_reset(
                conn, token=old_reset, new_password=PASSWORD + "-candidate", tenant=tenant,
            )
            recent_reset = fresh_reset(conn)
        temporary = f"{ACCOUNTS}/{setup}"
        assert admin.post(temporary + "/block", headers=csrf(admin)).status_code == 204
        assert admin.post(temporary + "/unblock", headers=csrf(admin)).status_code == 204
        assert next(row["status"] for row in admin.get(ACCOUNTS).json()["items"] if row["id"] == str(setup)) \
            == "Password setup required"
        with owner.begin() as conn:
            assert conn.scalar(select(ManagedLocalAccount.temporary_until).where(
                ManagedLocalAccount.principal_id == setup,
            )) == expires

        def remove(_):
            result = admin.post(path + "/remove", headers=csrf(admin), json={"username": member_name})
            return result.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(remove, range(2))) == [204, 404]
        assert member_name not in admin.get(ACCOUNTS).text
        assert admin.post(path + "/unblock", headers=csrf(admin)).status_code == 404
        assert signin(member, member_name).status_code == 401
        assert not member.get("/auth/session").json()["authenticated"]
        reused = admin.post(ACCOUNTS, headers=csrf(admin), json={"username": member_name})
        assert reused.status_code == 409
        assert reused.json()["detail"]["code"] == "ACCOUNT_NAME_UNAVAILABLE"
        history = admin.get("/api/audit").json()["items"]
        actors = {(row.get("actor_label"), row["action"]) for row in history}
        records = {(row.get("record_label"), row["action"]) for row in history}
        assert (member_name, "LOGIN_SUCCEEDED") in actors
        assert (member_name, "ACCOUNT_REMOVED") in records
    with owner.begin() as conn:
        assert conn.scalar(select(AuthSession.id_hash).where(AuthSession.id_hash == entra_id)) == entra_id
        for table in ("local_recovery_addresses", "local_recovery_challenges",
                      "local_enrollment_mail_jobs", "local_reset_mail_jobs"):
            assert not conn.scalar(text(f"SELECT EXISTS(SELECT 1 FROM {table} WHERE principal_id=:id)"),
                                   {"id": target})
        assert not redeem_reset(conn, token=recent_reset, new_password=PASSWORD + "-candidate", tenant=tenant)
        assert request_reset(conn, username=member_name, configured_origin=ORIGIN) is None
        tombstone = conn.execute(select(ManagedLocalAccount).where(
            ManagedLocalAccount.principal_id == target,
        )).one()
        assert tombstone.username == member_name and tombstone.password_hash == "!"
        assert tombstone.removed_at is not None and tombstone.blocked_at is not None
    with pytest.raises(IntegrityError), app.begin() as conn:
        conn.execute(text("UPDATE managed_local_accounts SET blocked_at=NULL WHERE principal_id=:id"),
                     {"id": target})
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM managed_local_accounts WHERE principal_id IN (:actor,:setup)"),
                     {"actor": managed_operator, "setup": setup})
        conn.execute(text("DELETE FROM msp_grants WHERE principal_id=:id"), {"id": operator.id})
