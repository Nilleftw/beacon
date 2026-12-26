"""Existing own-account preference can safely narrow the actual evidence scope."""

# ruff: noqa: F811
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import insert, text
from test_personal_advisories import make_account, personal_context, publish  # noqa: F401
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.db import MspGrant, Tenant
from beacon.findings import evaluate_asset
from beacon.inventory import AssetInput, create_asset, create_site
from beacon.personal_advisories import (
    configure_subscription,
    deliver_personal_advisory_one,
    stage_personal_advisories,
    subscription_status,
)
from tests.test_smtp_delivery import _settings

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon.example.test"


def test_personal_selected_customers_and_existing_default_all(personal_context, monkeypatch):
    owner, app, tenant, other, evaluator, _ = personal_context
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    third = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=evaluator.id, role="admin"))
        conn.execute(insert(Tenant).values(id=third, name="Unselected synthetic customer"))
    scoped_email = f"selected-{uuid4().hex}@example.test"
    all_email = f"all-{uuid4().hex}@example.test"
    selected = make_account(owner, ["viewer"], scoped_email)
    legacy = make_account(owner, ["viewer"], all_email)
    with app.begin() as conn:
        assert subscription_status(conn, selected)["scope"] == "all"
        status = configure_subscription(
            conn, selected, True, ["fortinet"], scope="customers", customer_ids=sorted([tenant, other])
        )
        assert status["scope"] == "customers"
        assert set(status["customer_ids"]) == {str(tenant), str(other)}
        assert len(status["customers"]) == 3
        assert configure_subscription(conn, legacy, True, ["fortinet"])["scope"] == "all"
        old_generation = conn.scalar(
            text("SELECT public.personal_scope_status(:id,NULL)"), {"id": selected.id}
        )
        assert (
            configure_subscription(conn, selected, True, ["fortinet"])["customer_ids"]
            == old_generation["customer_ids"]
        )

    # A newly added customer is not in the exact selected set.
    fourth = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(Tenant).values(id=fourth, name="Added after opt-in"))
    assets = []
    for customer in (tenant, other, third, fourth):
        site = create_site(app, evaluator, customer, "Synthetic Site")
        asset = create_asset(
            app,
            evaluator,
            customer,
            AssetInput(site, f"secret-{customer}.example.test", "fortinet", "fortimanager", "7.4.9"),
        )
        assets.append((customer, asset))
    advisory = publish(owner, 993)
    for customer, asset in assets:
        evaluate_asset(app, evaluator, customer, asset, "fortinet", advisory)
    assert stage_personal_advisories(app, evaluator, [tenant, other, third, fourth]) == 2
    assert stage_personal_advisories(app, evaluator, [tenant, other, third, fourth]) == 0
    sent = []
    for _ in range(2):
        assert (
            deliver_personal_advisory_one(
                owner, _settings(1), ORIGIN, lambda *args, **kwargs: sent.append(kwargs)
            )
            == "ACCEPTED"
        )
    mail = {m["recipients"][0]: m["body"] for m in sent}
    assert "Confirmed affected: 2 customers, 2 devices." in mail[scoped_email]
    assert "Confirmed affected: 4 customers, 4 devices." in mail[all_email]
    assert str(third) not in mail[scoped_email] and str(fourth) not in mail[scoped_email]

    # A scope expansion cancels previously queued work and starts a fresh
    # publisher boundary; no republishing old findings just because scope changed.
    next_advisory = publish(owner, 994)
    for customer, asset in assets:
        evaluate_asset(app, evaluator, customer, asset, "fortinet", next_advisory)
    assert stage_personal_advisories(app, evaluator, [tenant, other, third, fourth]) == 2
    with app.begin() as conn:
        assert (
            configure_subscription(conn, selected, True, ["fortinet"], scope="all", customer_ids=[])["scope"]
            == "all"
        )
    with owner.connect() as conn:
        assert (
            conn.scalar(
                text(
                    "SELECT status FROM personal_advisory_jobs WHERE principal_id=:id "
                    "AND vendor_advisory_id=:advisory"
                ),
                {"id": selected.id, "advisory": next_advisory},
            )
            == "CANCELLED"
        )
    assert stage_personal_advisories(app, evaluator, [tenant, other, third, fourth]) == 0


def test_scope_rejects_retired_or_unknown_customer(personal_context, monkeypatch):
    owner, app, tenant, other, evaluator, _ = personal_context
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    selected = make_account(owner, ["viewer"], f"scope-{uuid4().hex}@example.test")
    with owner.begin() as conn:
        conn.execute(
            text("UPDATE tenants SET retired_at=:stamp WHERE id=:tenant"),
            {"tenant": other, "stamp": datetime.now(UTC) - timedelta(days=1)},
        )
    for invalid in (other, uuid4()):
        with pytest.raises(ValueError), app.begin() as conn:
            configure_subscription(
                conn, selected, True, ["fortinet"], scope="customers", customer_ids=[invalid]
            )
    with app.begin() as conn:
        assert not subscription_status(conn, selected)["enabled"]
        assert configure_subscription(
            conn, selected, True, ["fortinet"], scope="customers", customer_ids=[tenant]
        )["enabled"]
        assert not configure_subscription(conn, selected, False, [], scope="customers", customer_ids=[other])[
            "enabled"
        ]


def test_entra_scope_requires_own_session_and_fresh_graph_proof(personal_context, monkeypatch):
    from beacon.inventory import TrustedPrincipal

    owner, app, tenant, other, evaluator, _ = personal_context
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    directory, registration, person, recipient = (uuid4() for _ in range(4))
    session = uuid4().hex + uuid4().hex
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM entra_sync_context"))
        conn.execute(
            text("""
          INSERT INTO entra_sync_context(directory,application,activation,
            graph_revision,graph_enabled,heartbeat)
          VALUES(:directory,gen_random_uuid(),:activation,gen_random_uuid(),true,clock_timestamp())
        """),
            {"directory": directory, "activation": registration},
        )
        conn.execute(
            text("""
          INSERT INTO entra_advisory_accounts(recipient,directory,object_id,activation,eligible,approved,
            sync_requested,graph_proof_until,mailbox,verified_at)
          VALUES(:recipient,:directory,:person,:activation,true,true,true,
            clock_timestamp()+interval '10 minutes','scope-entra@example.test',clock_timestamp())
        """),
            {"recipient": recipient, "directory": directory, "person": person, "activation": registration},
        )
        conn.execute(
            text("""
          INSERT INTO auth_sessions(id_hash,csrf_hash,principal_id,entra_tenant_id,entra_app_role,
            mail_activation,expires_at,absolute_expires_at)
          VALUES(:session,:session,:person,:directory,'viewer',:activation,
            clock_timestamp()+interval '30 minutes',clock_timestamp()+interval '8 hours')
        """),
            {"session": session, "person": person, "directory": directory, "activation": registration},
        )
    principal = TrustedPrincipal(person, entra_session_hash=session)
    with app.begin() as conn:
        status = subscription_status(conn, principal)
        assert status["available"]
        assert {str(tenant), str(other)} == {c["id"] for c in status["customers"]}
        result = configure_subscription(
            conn,
            principal,
            True,
            ["fortinet"],
            status["verification"],
            scope="customers",
            customer_ids=[other],
        )
        assert result["enabled"] and result["customer_ids"] == [str(other)]
        assert not conn.scalar(
            text("SELECT public.configure_personal_scope(:person,:session,'customers',CAST(:ids AS uuid[]))"),
            {"person": person, "session": "bad-session", "ids": [tenant]},
        )
        assert not subscription_status(conn, TrustedPrincipal(person))["customers"]
    with owner.begin() as conn:
        conn.execute(
            text(
                "UPDATE entra_advisory_accounts SET graph_proof_until=clock_timestamp()-interval '1 second'"
                " WHERE recipient=:recipient"
            ),
            {"recipient": recipient},
        )
    with app.begin() as conn:
        assert not subscription_status(conn, principal)["customers"]
        assert not conn.scalar(
            text("SELECT public.configure_personal_scope(:person,:session,'customers',CAST(:ids AS uuid[]))"),
            {"person": person, "session": session, "ids": [tenant]},
        )
