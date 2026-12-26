"""Scoped recipients use consent and never disclose other customer/device identities."""

# ruff: noqa: F811
import re
import secrets
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, insert, text
from test_personal_advisories import make_account, publish
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.db import MspGrant
from fortiwatch.external_contacts import token_digest
from fortiwatch.findings import evaluate_asset
from fortiwatch.global_advisory_recipients import (
    SMTP_GRANTS,
    deliver_global_advisory_one,
    deliver_global_invite_one,
    deliver_global_verification_one,
    list_external_recipients,
    list_recipients,
    save_contact,
    stage_global_advisories,
)
from fortiwatch.inventory import AssetInput, create_asset, create_site
from tests.test_smtp_delivery import _settings

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon.example.test"


def _contact(email, customers, **kwargs):
    return {
        "kind": "external",
        "email": email,
        "scope": "customers" if customers else "all",
        "customer_ids": [str(c) for c in customers],
        "vendors": ["fortinet"],
        "critical": False,
        "high": False,
        "kev": False,
        **kwargs,
    }


def _token(body, operation):
    return re.search(rf"/advisory-recipients/{operation}/([A-Za-z0-9_-]{{43}})", body).group(1)


def _redeem(engine, token, operation):
    with engine.begin() as conn:
        return conn.scalar(
            text("SELECT public.redeem_global_advisory(:proof,:operation)"),
            {"proof": token_digest(token), "operation": operation},
        )


@pytest.fixture
def global_worker(tenant_context):
    owner, *_ = tenant_context
    role = "recurring_smtp_" + uuid4().hex[:12]
    password = secrets.token_hex(24)
    with owner.begin() as conn:
        conn.execute(text(f"CREATE ROLE {role} LOGIN PASSWORD '{password}'"))
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
        for grant in SMTP_GRANTS:
            conn.execute(text(f"GRANT {grant} TO {role}"))
    worker = create_engine(owner.url.set(username=role, password=password))
    try:
        yield worker
    finally:
        worker.dispose()
        with owner.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))


def test_scoped_delivery_consent_and_no_leakage(tenant_context, global_worker):
    owner, app, tenant, other, evaluator, _ = tenant_context
    with owner.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE global_advisory_tokens,global_advisory_jobs,global_advisory_contacts,"
                "global_advisory_invites"
            )
        )
        conn.execute(insert(MspGrant).values(principal_id=evaluator.id, role="admin"))
    worker = global_worker
    sent = []

    def capture(*args, **kwargs):
        sent.append(kwargs)

    settings = _settings(1)
    scoped = _contact("external-one@example.test", [tenant])
    all_scope = _contact("external-all@example.test", [])
    with app.begin() as conn:
        a = save_contact(conn, scoped)
        save_contact(conn, all_scope)
        assert not any(i["enabled"] for i in list_recipients(conn)["items"])
    for _ in range(2):
        assert deliver_global_verification_one(worker, settings, ORIGIN, capture) == "ACCEPTED"
    assert len(sent) == 2
    for message in sent:
        assert _redeem(app, _token(message["body"], "verify"), "verify")
        assert not _redeem(app, _token(message["body"], "verify"), "verify")
    with app.begin() as conn:
        assert all(i["enabled"] for i in list_recipients(conn)["items"])
    assets = []
    for customer, hostname in ((tenant, "a-secret.example.test"), (other, "b-secret.example.test")):
        site = create_site(app, evaluator, customer, "Secret Site")
        asset = create_asset(
            app, evaluator, customer, AssetInput(site, hostname, "fortinet", "fortimanager", "7.4.9")
        )
        assets.append((customer, asset))
    advisory = publish(owner, 991)
    for customer, asset in assets:
        evaluate_asset(app, evaluator, customer, asset, "fortinet", advisory)
    assert stage_global_advisories(app, evaluator, [tenant, other]) == 2
    assert stage_global_advisories(app, evaluator, [tenant, other]) == 0
    sent.clear()
    for _ in range(2):
        assert deliver_global_advisory_one(worker, settings, ORIGIN, capture) == "ACCEPTED"
    by_email = {m["recipients"][0]: m for m in sent}
    scoped_mail = by_email["external-one@example.test"]
    assert "1 affected device in your subscription scope." in scoped_mail["body"]
    assert "2 affected devices in your subscription scope." in by_email["external-all@example.test"]["body"]
    for mail in sent:
        for secret in ("Synthetic Customer", "Secret Site", "a-secret", "b-secret", str(tenant), str(other)):
            assert secret not in mail["html_body"] and secret not in mail["body"]
        assert "#/advisories/" not in mail["body"]
    assert _redeem(app, _token(scoped_mail["body"], "unsubscribe"), "unsubscribe")
    assert not _redeem(app, _token(scoped_mail["body"], "unsubscribe"), "unsubscribe")
    edit = {k: v for k, v in scoped.items() if k not in {"kind", "email"}}
    edit["enabled"] = True
    edit["customer_ids"] = sorted([str(tenant), str(other)])
    with app.begin() as conn:
        save_contact(conn, edit, a)
        changed = next(i for i in list_recipients(conn)["items"] if i["id"] == str(a))
        assert not changed["enabled"] and changed["verification_status"] == "PENDING"
    assert deliver_global_verification_one(worker, settings, ORIGIN, capture) == "ACCEPTED"
    assert _redeem(app, _token(sent[-1]["body"], "verify"), "verify")
    assert stage_global_advisories(app, evaluator, [tenant, other]) == 0
    with owner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM global_advisory_jobs WHERE status='ACCEPTED'")) == 2


def test_verified_viewer_invite_not_auto_subscribe(tenant_context, global_worker):
    owner, app, tenant, other, evaluator, _ = tenant_context
    account = make_account(owner, ["viewer"], f"reader-{uuid4().hex}@example.test")
    worker = global_worker
    with app.begin() as conn:
        eligible = next(i for i in list_recipients(conn)["accounts"] if i["id"] == str(account.id))
        assert not eligible["subscribed"]
        external = list_external_recipients(conn)
        assert set(external) == {"items", "customers"}
        assert external["customers"]
        annotated = list_recipients(conn, account.id)["accounts"]
        assert [row["id"] for row in annotated if row["is_self"]] == [str(account.id)]
        assert conn.scalar(
            text("SELECT public.global_advisory_invite(CAST(:ids AS uuid[]))"), {"ids": [account.id]}
        )
    sent = []

    def ambiguous(*args, **kwargs):
        raise OSError("Uncertain")

    assert deliver_global_invite_one(worker, _settings(1), ORIGIN, ambiguous) == "UNCERTAIN"
    with owner.begin() as conn:
        conn.execute(
            text(
                "UPDATE global_advisory_invites SET requested_at=now()-interval '16 minutes'"
                " WHERE recipient=:recipient"
            ),
            {"recipient": account.id},
        )
    with app.begin() as conn:
        assert conn.scalar(
            text("SELECT public.global_advisory_invite(CAST(:ids AS uuid[]))"), {"ids": [account.id]}
        )
    assert (
        deliver_global_invite_one(worker, _settings(1), ORIGIN, lambda *args, **kwargs: sent.append(kwargs))
        == "ACCEPTED"
    )
    assert "unless you choose to subscribe" in sent[-1]["body"]
    with owner.connect() as conn:
        assert (
            conn.scalar(
                text("SELECT count(*) FROM personal_advisory_subscriptions WHERE principal_id=:id"),
                {"id": account.id},
            )
            == 0
        )
        # The dedicated SMTP role cannot read arbitrary recipient or evidence rows.
    with worker.connect() as conn:
        assert not conn.scalar(
            text("SELECT has_table_privilege(current_user,'global_advisory_contacts','SELECT')")
        )
        assert not conn.scalar(
            text("SELECT has_table_privilege(current_user,'global_advisory_jobs','SELECT')")
        )


def test_high_independent_no_critical_or_scope_leak(tenant_context, global_worker):
    from fortiwatch.db import Tenant

    owner, app, tenant, other, evaluator, _ = tenant_context
    third = uuid4()
    with owner.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE global_advisory_tokens,global_advisory_jobs,global_advisory_contacts,"
                "global_advisory_invites"
            )
        )
        conn.execute(insert(MspGrant).values(principal_id=evaluator.id, role="admin"))
        conn.execute(insert(Tenant).values(id=third, name="Secret third customer"))
    worker = global_worker
    sent = []

    def capture(*args, **kwargs):
        sent.append(kwargs)

    settings = _settings(1)
    with app.begin() as conn:
        save_contact(conn, _contact("high@example.test", [tenant, other], high=True))
        save_contact(conn, _contact("critical@example.test", [tenant, other], critical=True))
    for _ in range(2):
        assert deliver_global_verification_one(worker, settings, ORIGIN, capture) == "ACCEPTED"
    for message in sent:
        assert _redeem(app, _token(message["body"], "verify"), "verify")
    assets = []
    for customer in (tenant, other, third):
        site = create_site(app, evaluator, customer, "Secret Site")
        asset = create_asset(
            app,
            evaluator,
            customer,
            AssetInput(site, f"secret-{customer}.example.test", "fortinet", "fortimanager", "7.4.9"),
        )
        assets.append((customer, asset))
    advisory = publish(owner, 992)
    for customer, asset in assets:
        evaluate_asset(app, evaluator, customer, asset, "fortinet", advisory)
    assert stage_global_advisories(app, evaluator, [tenant, other, third]) == 1
    sent.clear()
    assert deliver_global_advisory_one(worker, settings, ORIGIN, capture) == "ACCEPTED"
    assert len(sent) == 1
    assert sent[0]["recipients"] == ["high@example.test"]
    assert "2 affected devices in your subscription scope." in sent[0]["body"]
    assert "High" in sent[0]["body"] and "Critical" not in sent[0]["body"]
    assert str(third) not in sent[0]["body"]
