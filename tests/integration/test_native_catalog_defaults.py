"""Fresh catalog defaults via actual Compose setup; no public network calls."""

import os
import secrets
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from beacon.vendor_modules import projected_product_generation, publish
from tools import compose_service
from tools.run_fortios_catalog import poll

pytestmark = pytest.mark.integration


@pytest.mark.parametrize(("initial", "activated"), [
    ("", {"fortinet", "cisco"}), ("none", set()), ("cisco,juniper", {"cisco"}),
])
def test_fresh_setup_activates_selected_catalogs_and_never_resets_installed_defaults(
    initial, activated, monkeypatch, tmp_path,
):
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url:
        pytest.skip("isolated catalog lab not configured")
    owner = make_url(owner_url)
    token = uuid4().hex
    database, app_role, source_role = (f"catalog_{kind}_{token}" for kind in ("db", "app", "source"))
    app_password, source_password, owner_password = (secrets.token_urlsafe(32) for _ in range(3))
    target = owner.set(database=database)
    root = create_engine(owner, isolation_level="AUTOCOMMIT")
    engine = create_engine(target)

    def db_url(role, password, *, driver=True):
        url = target if role == owner.username else target.set(username=role, password=password)
        if not driver:
            url = url.set(drivername="postgresql")
        return url.render_as_string(hide_password=False)

    monkeypatch.setattr(compose_service, "OWNER", owner.username)
    monkeypatch.setattr(compose_service, "APP", app_role)
    monkeypatch.setattr(compose_service, "SOURCE", source_role)
    monkeypatch.setattr(compose_service, "db_url", db_url)
    monkeypatch.setattr(compose_service, "initialize_tls", lambda: None)
    for key in ("BACKUP_DB_PASSWORD", "SMTP_DB_PASSWORD", "ENTRA_SYNC_DB_PASSWORD",
                "RECOVERY_MAIL_DB_PASSWORD", "RECOVERY_CLEANUP_DB_PASSWORD",
                "SEED_HASH", "INITIAL_KEY", "CHANGE_DIGEST"):
        monkeypatch.delenv(f"BEACON_RUNTIME_{key}", raising=False)
    for key, value in {
        "BEACON_RUNTIME_OWNER_DB_PASSWORD": owner_password,
        "BEACON_RUNTIME_APP_DB_PASSWORD": app_password,
        "BEACON_RUNTIME_SOURCE_DB_PASSWORD": source_password,
        "BEACON_RUNTIME_AUTH_MODE": "local",
        "BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED": "0",
        "BEACON_RUNTIME_TENANT_ID": str(uuid4()),
        "BEACON_RUNTIME_OPERATOR_ID": str(uuid4()),
        "BEACON_RUNTIME_EVALUATOR_ID": str(uuid4()),
        "BEACON_VENDOR_MODULES_ARCHIVE": "1",
        "BEACON_INITIAL_VENDOR_MODULES": initial,
    }.items():
        monkeypatch.setenv(key, value)
    try:
        with root.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        compose_service.setup()
        with engine.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor FROM native_vendor_modules WHERE enabled"))) & {
                "fortinet", "cisco"
            } == activated
            assert not conn.scalar(text(
                "SELECT count(*) FROM vendor_product_settings WHERE products IS NOT NULL OR generation<>0"
            ))
        monkeypatch.setenv("BEACON_RUNTIME_VENDOR_MODULES_DIR", str(tmp_path))
        publish(engine, tmp_path)
        for vendor, product in (("fortinet", "fortimanager"), ("cisco", "asa"), ("cisco", "ios"),
                                ("cisco", "meraki_mx"), ("cisco", "meraki_z"),
                                ("cisco", "meraki_mr"), ("cisco", "meraki_ms")):
            directory = tmp_path / product
            directory.mkdir()
            refresh = Mock()
            def stop(_seconds):
                raise StopIteration

            with pytest.raises(StopIteration):
                poll(directory, refresh, sleep=stop, clock=lambda: 100,
                     product_generation=lambda: projected_product_generation(vendor, product))
            assert bool(refresh.call_count) == (vendor in activated)
        with engine.begin() as conn:
            # An existing installation's real product selection/generation is preserved.
            conn.execute(text(
                "UPDATE vendor_product_settings SET generation=7,products=ARRAY['fortios'] "
                "WHERE vendor='fortinet'"
            ))
            conn.execute(text(
                "UPDATE vendor_product_settings SET generation=8,products=ARRAY['meraki_mr'] "
                "WHERE vendor='cisco'"
            ))
            selection_query = text(
                "SELECT vendor,products,generation FROM vendor_product_settings ORDER BY vendor"
            )
            prior = conn.execute(selection_query).all()
        publish(engine, tmp_path)
        for product in ("ios", "meraki_mx", "meraki_z", "meraki_mr", "meraki_ms"):
            enabled = projected_product_generation("cisco", product) is not None
            assert enabled == ("cisco" in activated and product == "meraki_mr")
        monkeypatch.setenv("BEACON_INITIAL_VENDOR_MODULES", "fortinet,cisco")
        compose_service.setup()
        with engine.connect() as conn:
            assert conn.execute(selection_query).all() == prior
    finally:
        engine.dispose()
        with root.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}"'))
            conn.execute(text(f'DROP ROLE IF EXISTS "{app_role}"'))
            conn.execute(text(f'DROP ROLE IF EXISTS "{source_role}"'))
        root.dispose()
