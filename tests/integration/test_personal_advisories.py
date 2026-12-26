"""Personal subscriptions: actual publisher provenance, confirmed counts and private delivery."""

# ruff: noqa: F811
import hashlib
import json
import os
import ssl
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import CSAF_RAW, CSAF_URL, ROOT, tenant_context  # noqa: F401

from fortiwatch.api import ProductionApiSettings
from fortiwatch.db import ManagedLocalAccount, ManagedLocalRole, MspGrant
from fortiwatch.findings import evaluate_asset
from fortiwatch.importer import import_csaf
from fortiwatch.inventory import AssetInput, TrustedPrincipal, create_asset, create_site
from fortiwatch.kev import KEV_URL
from fortiwatch.kev_db import import_kev
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.local_recovery import LocalRecoveryAddress
from fortiwatch.personal_advisories import (
    configure_subscription,
    deliver_personal_advisory_one,
    stage_personal_advisories,
    subscription_status,
)
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME
from fortiwatch.smtp_delivery import SMTPSettings
from tests.test_smtp_delivery import _relay, _settings, tls_config  # noqa: F401

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon.example.test"
PASSWORD = "synthetic-personal-subscription-password"


@pytest.fixture
def personal_context(tenant_context):
    owner, *_ = tenant_context
    with owner.begin() as conn:
        conn.execute(
            text("TRUNCATE personal_advisory_subscriptions,personal_advisory_jobs,personal_advisory_tokens")
        )
    return tenant_context


def make_account(owner, roles, email="recipient@example.test"):
    identity = uuid4()
    with owner.begin() as conn:
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=identity,
                username="personal-" + identity.hex[:8],
                password_hash=hash_password(PASSWORD),
                roles=roles,
            )
        )
        conn.execute(
            insert(LocalRecoveryAddress).values(
                principal_id=identity,
                verified_email=email,
                verified_at=text("clock_timestamp()"),
            )
        )
    return TrustedPrincipal(identity)


def publish(owner, suffix, *, live=True, initial=None):
    raw = json.loads(CSAF_RAW)
    tracking = raw["document"]["tracking"]
    advisory = f"FG-IR-26-{suffix}"
    tracking["id"] = advisory
    timestamp = initial or datetime.now(UTC).strftime("%Y-%m-%dT00:00:00Z")
    tracking["initial_release_date"] = timestamp
    tracking["current_release_date"] = timestamp
    # Keep the public fixture's product/status evidence intact.
    for vuln in raw["vulnerabilities"]:
        for ref in vuln.get("references", []):
            ref["url"] = "https://fortiguard.fortinet.com/psirt/" + advisory
    import_csaf(
        owner,
        json.dumps(raw).encode(),
        CSAF_URL.replace("fg-ir-26-247", advisory.lower()),
        live_publication=live,
    )
    return advisory


def subscribe(app, account, vendors, enabled=True):
    with app.begin() as conn:
        return configure_subscription(conn, account, enabled, vendors)


def test_current_publication_confirmed_counts_tls_and_unsubscribe(
    personal_context, tls_config, monkeypatch, tmp_path
):
    owner, app, tenant, other, evaluator, _ = personal_context
    monkeypatch.setenv("FW_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=evaluator.id, role="admin"))
    reader = make_account(owner, ["viewer"])
    cisco_only = make_account(owner, ["viewer"], "cisco@example.test")
    assert subscribe(app, reader, ["fortinet", "cisco", "fortinet"])["vendors"] == ["cisco", "fortinet"]
    assert subscribe(app, cisco_only, ["cisco"])["enabled"]
    sites = {
        tenant: create_site(app, evaluator, tenant, "Synthetic private site A"),
        other: create_site(app, evaluator, other, "Synthetic private site B"),
    }
    assets = []
    for customer, name, version in [
        (tenant, "secret-a.example.test", "7.4.9"),
        (tenant, "secret-b.example.test", "7.4.9"),
        (other, "secret-c.example.test", "7.4.9"),
        (other, "unknown.example.test", "unreadable"),
    ]:
        asset = create_asset(
            app, evaluator, customer, AssetInput(sites[customer], name, "fortinet", "fortimanager", version)
        )
        assets.append((customer, asset))

    historical = publish(owner, 901, live=False)
    old = publish(owner, 902, initial=(datetime.now(UTC) - timedelta(days=30)).strftime("%Y-%m-%dT00:00:00Z"))
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    current = publish(owner, 903)
    prior_exact = publish(owner, 905, initial=(datetime.now(UTC) - timedelta(hours=1)).isoformat())
    for advisory in (historical, old, current, prior_exact):
        for customer, asset in assets:
            evaluate_asset(app, evaluator, customer, asset, "fortinet", advisory)
    with owner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM advisory_live_publications")) == 2
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 1
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 0
    # The selected recipient is a Viewer, not an operator or Technician.
    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    with _relay("starttls", server_context) as relay:
        assert deliver_personal_advisory_one(owner, _settings(relay.server_address[1]), ORIGIN) == "ACCEPTED"
        mime = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        plain = mime.get_body(preferencelist=("plain",)).get_content()
        html = mime.get_body(preferencelist=("html",)).get_content()
        assert "Confirmed affected: 2 customers, 3 devices." in plain
        assert "Only confirmed matches are included." in plain
        assert (
            'font-size:12px;line-height:16px;color:#c6c6c6;margin:8px 0">Only confirmed matches are included.'
            in html
        )
        assert "Beacon matched newly published" not in plain and "Beacon matched newly published" not in html
        assert "Counts reflect confirmed software matches" not in plain
        assert "Counts reflect confirmed software matches" not in html
        assert "unknown.example.test" not in plain and "secret-" not in plain
        assert (
            "Synthetic private site" not in plain
            and historical not in plain
            and old not in plain
            and prior_exact not in plain
        )
        assert "fortinet%3A" + current in plain
        assert "<strong>CVE-2026-126232</strong>" in html
        assert ">High</span>" in html and ">KEV</span>" in html
        assert "Highest matched severity: High" in plain
        assert "· KEV" in plain
        assert "Affected products: FortiManager" in plain
        assert "Synthetic RADIUS certificate validation example" in plain
        assert 'href="' + ORIGIN + "/#/advisories/fortinet%3A" + current + '/home"' in html
        assert ">Unsubscribe</a> from vulnerability notifications." in html
        assert html.count("#/advisory-subscription/unsubscribe/") == 1
        assert "text-decoration:underline" in html
        assert mime["To"] == "recipient@example.test"
        assert not mime["List-Unsubscribe-Post"]
        (tmp_path / "personal-advisory.html").write_text(html)
        (tmp_path / "personal-advisory.txt").write_text(plain)
        token = plain.strip().rsplit("/", 1)[1]
    assert (
        deliver_personal_advisory_one(
            owner,
            SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test"),
            ORIGIN,
            lambda *_a, **_k: pytest.fail("Unexpected duplicate"),
        )
        is None
    )
    # Retry only explicit SMTP rejection, never lost final acceptance. The same
    # recipient/batch identity remains stable for repeated delivery attempts.
    second = publish(owner, 907)
    for customer, asset in assets:
        evaluate_asset(app, evaluator, customer, asset, "fortinet", second)
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 1
    with owner.begin() as conn:
        conn.execute(text("UPDATE personal_advisory_subscriptions SET next_digest_at=clock_timestamp()"))
    from fortiwatch.smtp_delivery import send_text

    sent = []

    def capture(settings, **message):
        sent.append(message)
        send_text(settings, **message)

    with _relay("temporary-data", server_context) as relay:
        assert (
            deliver_personal_advisory_one(owner, _settings(relay.server_address[1]), ORIGIN, capture)
            == "TEMPORARY"
        )
    with owner.begin() as conn:
        conn.execute(
            text("UPDATE personal_advisory_jobs SET next_attempt_at=clock_timestamp() WHERE status='PENDING'")
        )
    with _relay("lost-final-reply", server_context) as relay:
        assert (
            deliver_personal_advisory_one(owner, _settings(relay.server_address[1]), ORIGIN, capture)
            == "UNCERTAIN"
        )
    assert sent[0]["message_id"] == sent[1]["message_id"]
    assert (
        deliver_personal_advisory_one(
            owner,
            SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test"),
            ORIGIN,
            lambda *_a, **_k: pytest.fail("Unexpected replay"),
        )
        is None
    )
    local = LocalAuthSettings(
        ORIGIN,
        "synthetic-personal-mail-verify-session-key",
        "operator",
        hash_password(PASSWORD),
        evaluator.id,
        tenant,
    )
    config = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], local, True)
    with TestClient(create_production_app(config), base_url=ORIGIN) as public:
        assert public.get("/api/public/advisory-subscription/unsubscribe?token=" + token).status_code == 405
        assert (
            public.post("/api/public/advisory-subscription/unsubscribe", json={"token": token}).status_code
            == 204
        )
        assert (
            public.post("/api/public/advisory-subscription/unsubscribe", json={"token": token}).status_code
            == 422
        )
    with app.begin() as conn:
        assert not subscription_status(conn, reader)["enabled"]
    # A device added after the live advisory's first observation cannot create
    # another subscription event, nor can a reassessment of the existing advisory.
    subscribe(app, reader, ["fortinet"])
    new = publish(owner, 904)
    added = create_asset(
        app,
        evaluator,
        tenant,
        AssetInput(sites[tenant], "late-device.example.test", "fortinet", "fortimanager", "7.4.9"),
    )
    evaluate_asset(app, evaluator, tenant, added, "fortinet", new)
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 0


def test_personal_status_csrf_rights_and_address_revocation(personal_context, monkeypatch):
    owner, app, tenant, other, operator, _ = personal_context
    monkeypatch.setenv("FW_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        role = uuid4().hex[:12]
        conn.execute(
            insert(ManagedLocalRole).values(
                id=role, name="Synthetic custom read", permissions=["advisories_read"]
            )
        )
        denied = uuid4().hex[:12]
        conn.execute(
            insert(ManagedLocalRole).values(
                id=denied, name="Synthetic custom without read", permissions=["devices_read"]
            )
        )
    viewer = make_account(owner, ["viewer"])
    custom = make_account(owner, [role], "custom@example.test")
    no_read = make_account(owner, [denied], "no-read@example.test")
    with app.begin() as conn:
        assert subscription_status(conn, custom)["available"]
        assert subscription_status(conn, no_read)["reason"] == "NO_ADVISORY_ACCESS"
    local = LocalAuthSettings(
        ORIGIN,
        "synthetic-personal-session-key-long-enough",
        "operator",
        hash_password(PASSWORD),
        operator.id,
        tenant,
    )
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], local, True)
    with owner.connect() as conn:
        username = conn.scalar(
            text("SELECT username FROM managed_local_accounts WHERE principal_id=:id"), {"id": viewer.id}
        )
    path = "/api/account/advisory-subscription"
    with TestClient(create_production_app(settings), base_url=ORIGIN) as client:
        assert (
            client.post(
                "/auth/local/login",
                headers={"Origin": ORIGIN},
                json={"username": username, "password": PASSWORD},
            ).status_code
            == 204
        )
        assert client.get(path).json()["email_masked"] == "r•••@example.test"
        body = {"enabled": True, "vendors": ["fortinet"]}
        assert client.put(path, json=body).status_code == 403
        headers = {"Origin": ORIGIN, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}
        assert client.put(path, json=body, headers=headers).status_code == 200
        assert (
            client.put(
                path, json={"enabled": True, "vendors": ["attacker.example.test"]}, headers=headers
            ).status_code
            == 422
        )
        with owner.begin() as conn:
            conn.execute(
                text(
                    "UPDATE local_recovery_addresses SET verified_email='new@example.test', "
                    "verified_at=clock_timestamp() WHERE principal_id=:id"
                ),
                {"id": viewer.id},
            )
        status = client.get(path).json()
        assert status["reason"] == "ADDRESS_CHANGED" and not status["enabled"] and status["available"]
        assert client.put(path, json=body, headers=headers).json()["enabled"]
        with owner.begin() as conn:
            conn.execute(
                text(
                    "UPDATE managed_local_accounts SET roles=ARRAY[:role]::varchar[] WHERE principal_id=:id"
                ),
                {"id": viewer.id, "role": denied},
            )
        assert client.get(path).json()["reason"] == "NO_ADVISORY_ACCESS"
        assert client.put(path, json=body, headers=headers).status_code == 422
        assert client.put(path, json={"enabled": False, "vendors": []}, headers=headers).status_code == 200
    with TestClient(create_production_app(settings), base_url=ORIGIN) as anonymous:
        assert anonymous.get(path).status_code == 403
        assert (
            anonymous.post("/api/public/advisory-subscription/unsubscribe", json={"token": "bad"}).status_code
            == 422
        )


def test_delivery_rechecks_account_and_restore_guard(personal_context, monkeypatch):
    from sqlalchemy import create_engine, event
    from sqlalchemy.exc import DBAPIError

    owner, app, tenant, other, evaluator, _ = personal_context
    monkeypatch.setenv("FW_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=evaluator.id, role="analyst"))
    reader = make_account(owner, ["viewer"])
    subscribe(app, reader, ["fortinet"])
    site = create_site(app, evaluator, tenant, "Synthetic private site")
    asset = create_asset(
        app, evaluator, tenant, AssetInput(site, "private.example.test", "fortinet", "fortimanager", "7.4.9")
    )
    advisory = publish(owner, 906)
    evaluate_asset(app, evaluator, tenant, asset, "fortinet", advisory)
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 1
    role = "personal_worker_" + uuid4().hex[:12]
    with owner.begin() as conn:
        conn.execute(text(f"CREATE ROLE {role} NOLOGIN"))
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
        conn.execute(text(f"GRANT EXECUTE ON FUNCTION claim_personal_advisory(text) TO {role}"))
        conn.execute(text(f"GRANT EXECUTE ON FUNCTION finish_personal_advisory(uuid,text) TO {role}"))
    worker = create_engine(owner.url)

    @event.listens_for(worker, "connect")
    def set_role(dbapi_conn, _):
        dbapi_conn.execute(f"SET ROLE {role}")
        dbapi_conn.commit()

    try:
        for table in (
            "personal_advisory_subscriptions",
            "personal_advisory_jobs",
            "personal_advisory_tokens",
            "local_recovery_addresses",
            "assets",
            "findings",
        ):
            with pytest.raises(DBAPIError), worker.connect() as conn:
                conn.execute(text(f"SELECT * FROM {table}"))
        with owner.begin() as conn:
            conn.execute(
                text("UPDATE managed_local_accounts SET blocked_at=clock_timestamp() WHERE principal_id=:id"),
                {"id": reader.id},
            )
        relay = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
        assert (
            deliver_personal_advisory_one(
                worker, relay, ORIGIN, lambda *_a, **_k: pytest.fail("Revoked recipient")
            )
            is None
        )
        with owner.connect() as conn:
            assert (
                conn.scalar(text("SELECT count(*) FROM personal_advisory_jobs WHERE status='CANCELLED'")) == 1
            )
        # Apply exactly the documented restore guard in a transaction. The
        # restored-copy SQL suppresses all queued mail; rollback proves no source edit.
        with owner.connect() as conn:
            instructions = (ROOT / "docs/OPERATIONS.md").read_text()
            guard = instructions.split(
                "-- Prevent replay from this restored copy; preserve historical delivery results.", 1
            )[1].split("COMMIT;", 1)[0]
            conn.exec_driver_sql(guard)
            assert (
                conn.scalar(text("SELECT count(*) FROM personal_advisory_subscriptions WHERE enabled")) == 0
            )
            assert conn.scalar(text("SELECT count(*) FROM personal_advisory_tokens")) == 0
            conn.rollback()
        with owner.connect() as conn:
            assert (
                conn.scalar(text("SELECT count(*) FROM personal_advisory_subscriptions WHERE enabled")) == 1
            )
    finally:
        worker.dispose()
        with owner.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))


def test_cisco_and_msrc_live_provenance_excludes_direct_backfill(personal_context):
    from fortiwatch.cisco_db import import_cisco
    from fortiwatch.msrc import store

    owner, *_ = personal_context
    today = datetime.now(UTC).strftime("%Y-%m-%dT00:00:00Z")
    year = datetime.now(UTC).year
    for suffix, live in (("current", True), ("history", False)):
        document = json.loads((ROOT / "tests/fixtures/cisco/synthetic-cisco-firewall.json").read_bytes())
        identity = "cisco-sa-synthetic-" + suffix
        document["document"]["tracking"].update(
            id=identity, initial_release_date=today, current_release_date=today
        )
        raw = json.dumps(document).encode()
        checksum = f"{hashlib.sha512(raw).hexdigest()}  {identity}.json".encode()
        import_cisco(owner, raw, checksum, f"{year}/{identity}.json", live_publication=live)
    month = datetime.now(UTC).strftime("%Y-%b")
    for identity, live in (("CVE-2026-998801", True), ("CVE-2026-998802", False)):
        record = {
            "month": month,
            "cve": identity,
            "title": "Synthetic release",
            "components": ["Windows Kernel"],
            "published": today,
            "updated": today,
            "revision": "1",
            "products": {},
        }
        with owner.begin() as conn:
            store(conn, month, {identity: record}, {}, live_publication=live)
    with owner.connect() as conn:
        rows = conn.execute(
            text("SELECT vendor,vendor_advisory_id,source_kind FROM advisory_live_publications")
        ).all()
        assert {tuple(row) for row in rows} == {
            ("cisco", "cisco-sa-synthetic-current", "CISCO_CHANGES"),
            ("microsoft", "CVE-2026-998801", "MSRC_CURRENT"),
        }


def test_upgrade_preserves_old_migration_data(personal_context):
    import subprocess
    import sys

    from sqlalchemy import create_engine

    owner, *_ = personal_context
    database = "personal_upgrade_" + uuid4().hex[:12]
    admin = create_engine(owner.url, isolation_level="AUTOCOMMIT")
    target_url = owner.url.set(database=database)
    target = create_engine(target_url)
    try:
        with admin.connect() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE {database}")

        def migrate(revision):
            subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", revision],
                cwd=ROOT,
                env={
                    **os.environ,
                    "FORTIWATCH_DATABASE_URL": target_url.render_as_string(hide_password=False),
                },
                check=True,
                capture_output=True,
            )

        migrate("0088_account_invitations")
        tenant, recipient = uuid4(), uuid4()
        with target.begin() as conn:
            conn.execute(
                text("INSERT INTO tenants(id,name) VALUES (:id,'Synthetic upgrade customer')"), {"id": tenant}
            )
            conn.execute(
                text("""
              INSERT INTO finding_alert_subscriptions
                (tenant_id,generation,recipient_id,verified_at,enabled,critical,kev)
              VALUES (:tenant,:generation,:recipient,clock_timestamp(),true,true,false)
            """),
                {"tenant": tenant, "generation": uuid4(), "recipient": recipient},
            )
        migrate("0089_personal_advisories")
        with target.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "0089_personal_advisories"
            assert conn.scalar(text("SELECT recipient_id FROM finding_alert_subscriptions")) == recipient
            assert conn.scalar(text("SELECT count(*) FROM personal_advisory_subscriptions")) == 0
            assert conn.scalar(text("SELECT count(*) FROM advisory_live_publications")) == 0
        with target.begin() as conn:
            conn.execute(text("INSERT INTO personal_advisory_subscriptions "
                              "(principal_id,generation,verified_at,enabled,vendors) "
                              "VALUES (:id,gen_random_uuid(),now(),true,ARRAY['cisco'])"), {"id": recipient})
        migrate("0090_entra_advisories")
        old_entra = uuid4()
        with target.begin() as conn:
            conn.execute(text("""
                INSERT INTO entra_advisory_accounts
                  (recipient,directory,object_id,activation,deadline,mailbox,verified_at)
                VALUES (:id,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),
                        now()+interval '30 minutes','old@example.test',now())
            """), {"id": old_entra})
            conn.execute(text("""
                INSERT INTO personal_advisory_subscriptions
                  (principal_id,generation,verified_at,enabled,vendors)
                VALUES (:id,gen_random_uuid(),now(),true,ARRAY['fortinet'])
            """), {"id": old_entra})
        migrate("0091_entra_mail_access")
        approved = uuid4()
        with target.begin() as conn:
            conn.execute(text("""INSERT INTO entra_advisory_accounts
                (recipient,directory,object_id,activation,eligible,approved,mailbox,verified_at)
                VALUES (:id,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),true,true,
                    'approved@example.test',now())"""), {"id": approved})
            conn.execute(text("""INSERT INTO personal_advisory_subscriptions
                (principal_id,generation,verified_at,enabled,vendors) VALUES
                (:id,gen_random_uuid(),now(),true,ARRAY['fortinet'])"""), {"id": approved})
            conn.execute(text("""INSERT INTO personal_advisory_jobs
                (id,principal_id,generation,vendor,vendor_advisory_id,cves,evidence)
                SELECT gen_random_uuid(),principal_id,generation,'fortinet','synthetic',
                    ARRAY['CVE-2025-1234'],'[]'::jsonb
                FROM personal_advisory_subscriptions WHERE principal_id=:id"""), {"id": approved})
        migrate("0099_backup_audit")
        with target.connect() as conn:
            old_claim = conn.scalar(text(
                "SELECT pg_get_functiondef('public.claim_personal_advisory(text)'::regprocedure)"
            ))
            old_grants = conn.scalar(text("SELECT proacl::text FROM pg_proc WHERE oid="
                                          "'public.claim_personal_advisory(text)'::regprocedure"))
        migrate("0100_personal_ratings")
        with target.connect() as conn:
            new_claim = conn.scalar(text(
                "SELECT pg_get_functiondef('public.claim_personal_advisory(text)'::regprocedure)"
            ))
            assert "'kev_cves'" in new_claim and "'cvss_base_score'" in new_claim
            assert conn.scalar(text("SELECT proacl::text FROM pg_proc WHERE oid="
                                    "'public.claim_personal_advisory(text)'::regprocedure")) == old_grants
        subprocess.run(
            [sys.executable, "-m", "alembic", "downgrade", "0099_backup_audit"], cwd=ROOT,
            env={**os.environ, "FORTIWATCH_DATABASE_URL": target_url.render_as_string(hide_password=False)},
            check=True, capture_output=True,
        )
        with target.connect() as conn:
            assert conn.scalar(text(
                "SELECT pg_get_functiondef('public.claim_personal_advisory(text)'::regprocedure)"
            )) == old_claim
        migrate("head")
        with target.connect() as conn:
            assert not conn.scalar(text("SELECT enabled FROM personal_advisory_subscriptions "
                                        "WHERE principal_id=:id"), {"id": approved})
            assert conn.scalar(text("SELECT status FROM personal_advisory_jobs "
                                    "WHERE principal_id=:id"), {"id": approved}) == "CANCELLED"
            assert not conn.scalar(text("SELECT entra_advisory_live(a) FROM entra_advisory_accounts a "
                                        "WHERE recipient=:id"), {"id": approved})
            assert conn.scalar(
                text("SELECT enabled FROM personal_advisory_subscriptions WHERE principal_id=:id"),
                {"id": recipient},
            )
            assert not conn.scalar(text("""
                SELECT approved OR eligible OR mailbox IS NOT NULL OR enabled
                FROM entra_advisory_accounts a JOIN personal_advisory_subscriptions s
                ON a.recipient=s.principal_id WHERE a.recipient=:id
            """), {"id": old_entra})
    finally:
        target.dispose()
        with admin.connect() as conn:
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS {database}")
        admin.dispose()


def test_assignment_notification_opt_in_mail(personal_context):
    from fortiwatch.assignment_notifications import deliver_assignment_notice_one
    from fortiwatch.finding_assignments import change_assignment

    owner, app, tenant, _, operator, _ = personal_context
    recipient = make_account(owner, ["technician"], "synthetic-assign@example.test")
    site = create_site(app, operator, tenant, "Synthetic assignment notification site")
    asset = create_asset(app, operator, tenant, AssetInput(site, "synthetic-assignment.example",
                                                            "fortinet", "fortimanager", "7.4.9"))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    key = asset, "fortinet", "FG-IR-26-247"
    evaluate_asset(app, operator, tenant, *key)
    args = {
        "person": recipient.id, "directory": "00000000-0000-0000-0000-000000000000",
        "registration": "00000000-0000-0000-0000-000000000000",
    }
    with app.begin() as conn:
        assert conn.scalar(
            text("SELECT public.assignment_notice_preference(:person,:directory,:registration)"), args
        ) == {"available": True, "enabled": False}
        assert conn.scalar(text(
            "SELECT public.set_assignment_notice_preference(:person,:directory,:registration,true)"
        ), args)
    change_assignment(app, None, operator, tenant, key, recipient.id, None, 0)
    calls = []
    # Owner is used by this disposable test only; production grants only queue procedures to SMTP.
    assert deliver_assignment_notice_one(owner, object(), ORIGIN,
                                         sender=lambda *a, **kw: calls.append(kw)) == "ACCEPTED"
    assert len(calls) == 1 and calls[0]["recipients"] == ["synthetic-assign@example.test"]
    assert "synthetic-assignment.example" not in calls[0]["body"]
    assert "FG-IR-26-247" not in calls[0]["html_body"]
    assert ">Sign in to Beacon</a>" in calls[0]["html_body"]
    assert "Settings → Notifications → My notifications" in calls[0]["body"]
    assert "#/notifications" in calls[0]["html_body"]
    assert "Unsubscribe" not in calls[0]["html_body"]
    assert deliver_assignment_notice_one(owner, object(), ORIGIN,
                                         sender=lambda *a, **kw: calls.append(kw)) is None


def test_assignment_notification_entra_fresh_proof_and_denial(personal_context, monkeypatch):
    from fortiwatch import assignment_notifications
    from fortiwatch.db import EntraAssignmentProfile
    from fortiwatch.entra_assignment_profiles import profile_scope
    from fortiwatch.finding_assignments import change_assignment

    owner, app, tenant, _, operator, _ = personal_context
    directory, registration, person, revision, application = (uuid4() for _ in range(5))
    ids = {"directory": directory, "registration": registration, "person": person}
    with owner.begin() as conn:
        conn.execute(text("SELECT public.invalidate_entra_mail(NULL)"))
        conn.execute(text("TRUNCATE assignment_notices,assignment_notice_preferences"))
        profile_scope(conn, directory)
        conn.execute(insert(EntraAssignmentProfile).values(
            entra_tenant_id=directory, principal_id=person, display_name="Synthetic Technician",
            account_handle="technician@example.test", last_verified_role="analyst"))
        conn.execute(text("""
            INSERT INTO entra_sync_context
                (directory,application,activation,heartbeat,graph_enabled,graph_revision)
            VALUES(:directory,:application,:registration,clock_timestamp(),true,:revision)
            """), {**ids, "application": application, "revision": revision})
        conn.execute(text("""
            INSERT INTO entra_advisory_accounts
            (directory,object_id,activation,eligible,approved,sync_requested,mailbox,verified_at,graph_proof_until)
            VALUES(:directory,:person,:registration,true,true,true,'technician@example.test',
                   clock_timestamp(),clock_timestamp()+interval '40 seconds')
            """), ids)
    with app.begin() as conn:
        assert conn.scalar(text(
            "SELECT public.set_assignment_notice_preference(:person,:directory,:registration,true)"
        ), ids)
    site = create_site(app, operator, tenant, "Synthetic Entra reminder site")
    calls, proofs = [], []
    outcome = "ALLOWED"

    old_sleep = assignment_notifications.time.sleep

    def finish_proof(seconds):
        if seconds != 0.25:
            return old_sleep(seconds)
        with owner.begin() as conn:
            target = conn.execute(text("SELECT * FROM public.claim_entra_graph_target(:revision)"),
                                  {"revision": revision}).one()
            assert target.person == person and target.request is not None
            proofs.append(target.request)
            assert conn.scalar(text("SELECT public.finish_entra_graph_target("
                                    ":revision,:id,:lease,:request,:outcome)"), {
                "revision": revision, "id": target.recipient, "lease": target.lease,
                "request": target.request, "outcome": outcome,
            })

    monkeypatch.setattr(assignment_notifications.time, "sleep", finish_proof)
    for index in range(2):
        asset = create_asset(app, operator, tenant, AssetInput(
            site, f"entra-reminder-{index}.example", "fortinet", "fortimanager", "7.4.9"))
        import_csaf(owner, CSAF_RAW, CSAF_URL)
        key = asset, "fortinet", "FG-IR-26-247"
        evaluate_asset(app, operator, tenant, *key)
        change_assignment(app, None, operator, tenant, key, person, None, 0,
                          directory=directory, registration=registration)
        outcome = "ALLOWED" if index == 0 else "DENIED"
        assert assignment_notifications.deliver_assignment_notice_one(
            owner, object(), ORIGIN, sender=lambda *a, **kw: calls.append(kw)
        ) == ("ACCEPTED" if index == 0 else "CANCELLED")
    assert len(set(proofs)) == 2  # distinct per-dispatch proof, never reuse the previous proof
    assert len(calls) == 1 and calls[0]["recipients"] == ["technician@example.test"]
    assert "entra-reminder" not in calls[0]["body"]
    with owner.begin() as conn:
        assert not conn.scalar(
            text("SELECT eligible FROM entra_advisory_accounts WHERE object_id=:person"), ids)
        assert conn.execute(text("SELECT mail_status FROM assignment_notices WHERE person=:person "
                                 "ORDER BY created_at"), ids).scalars().all() == ["ACCEPTED", "CANCELLED"]
        conn.execute(text("SELECT public.invalidate_entra_mail(NULL)"))
    assert assignment_notifications.deliver_assignment_notice_one(
        owner, object(), ORIGIN, sender=lambda *a, **kw: calls.append(kw)
    ) is None
