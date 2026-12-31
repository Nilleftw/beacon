"""Actual PostgreSQL domain integration with fictional normalized NetBox device records."""

from uuid import uuid4

import pytest
from sqlalchemy import text
from test_tenant_isolation import CSAF_RAW, CSAF_URL, tenant_context  # noqa:F401

from beacon import netbox_inventory as netbox
from beacon.importer import import_csaf
from beacon.inventory import AssetInput, create_asset, create_site, list_assets, update_asset_version

pytestmark = pytest.mark.integration
ORIGIN = "https://netbox.example.test"


def device(device_id=101, name="synthetic-fw.example", **changes):
    return {
        "id": device_id,
        "name": name,
        "tenant_id": 5,
        "tenant_name": "Synthetic source tenant",
        "site_id": 10,
        "site_name": "Synthetic source site",
        "device_type_id": 20,
        "model": "FMG-VM",
        "manufacturer": "Fortinet",
        "manufacturer_id": 30,
        "platform": "FortiManager",
        "platform_id": 40,
        "firmware": "7.4.9",
        "firmware_field": "firmware",
        "last_updated": "2026-12-29T10:00:00Z",
        "status": "active",
        "etag": '"synthetic"',
        **changes,
    }


def configure(owner, connection_id, origin=ORIGIN, generation=1):
    with owner.begin() as conn:
        conn.execute(
            text("""
            INSERT INTO netbox_configuration(singleton,connection_id,origin,generation,firmware_field,tested,
                enabled,writeback_enabled) VALUES(true,:id,:origin,:generation,'firmware',true,true,true)
            ON CONFLICT(singleton) DO UPDATE SET connection_id=EXCLUDED.connection_id,origin=EXCLUDED.origin,
                generation=EXCLUDED.generation,tested=true,enabled=true,writeback_enabled=true
        """),
            {"id": connection_id, "origin": origin, "generation": generation},
        )


def inputs(connection, tenant, site, devices, mappings=None, generation=1, origin=ORIGIN):
    return {
        "connection_id": connection,
        "origin": origin,
        "generation": generation,
        "tenant_id": tenant,
        "site_id": site,
        "devices": devices,
        "mappings": mappings or {d["id"]: {"vendor": "fortinet", "product": "fortimanager"} for d in devices},
    }


def commit(app, actor, args):
    plan = netbox.preview_import(app, actor, **args)
    assert plan["can_commit"], plan
    return netbox.commit_import(app, actor, **args, approval_hash=plan["approval_hash"])


def test_netbox_create_update_writeback_reevaluation_and_idempotency(tenant_context):  # noqa:F811
    owner, app, first, second, actor, (other, viewer) = tenant_context
    connection = uuid4()
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE netbox_asset_links,netbox_connection_identities,netbox_configuration"))
    configure(owner, connection)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, actor, first, "Synthetic target")
    site_b = create_site(app, other, second, "Hidden target")
    unrelated = create_asset(
        app,
        actor,
        first,
        AssetInput(
            site, "existing.example", "fortinet", "fortimanager", "7.4.9", external_id="unrelated-cmdb-id"
        ),
    )
    d = device()
    args = inputs(connection, first, site, [d])
    preview = netbox.preview_import(app, actor, **args)
    assert preview["approval_hash"] == netbox.preview_import(app, actor, **args)["approval_hash"]
    assert preview["rows"][0]["action"] == "create" and preview["can_commit"]
    assert len(list_assets(app, actor, first)) == 1  # preview read-only
    with pytest.raises(PermissionError):
        netbox.preview_import(app, viewer, **args)
    with pytest.raises(PermissionError):
        netbox.preview_import(app, other, **args)
    stale = inputs(connection, first, site, [{**d, "last_updated": "2026-12-29T10:01:00Z"}])
    with pytest.raises(netbox.NetBoxConflict):
        netbox.commit_import(app, actor, **stale, approval_hash=preview["approval_hash"])
    created = netbox.commit_import(app, actor, **args, approval_hash=preview["approval_hash"])
    from uuid import UUID

    asset = UUID(created["rows"][0]["asset_id"])
    rows = {r["id"]: r for r in list_assets(app, actor, first)}
    assert rows[unrelated]["external_id"] == "unrelated-cmdb-id" and rows[asset]["external_id"] is None
    assert rows[asset]["version"] == "7.4.9"
    link_args = {"connection_id": connection, "origin": ORIGIN, "tenant_id": first, "asset_id": asset}
    assert netbox.linked_device_id(app, actor, **link_args) == d["id"]
    assert (
        netbox.list_links(app, actor, connection_id=connection, origin=ORIGIN, tenant_id=first)[0]["asset_id"]
        == asset
    )
    with pytest.raises(PermissionError):
        netbox.linked_device_id(app, other, **link_args)
    assert netbox.list_links(app, other, connection_id=connection, origin=ORIGIN, tenant_id=second) == []
    cross = netbox.preview_import(app, other, **inputs(connection, second, site_b, [d]))
    assert cross["rows"][0]["action"] == "conflict" and cross["rows"][0]["asset_id"] is None
    assert cross["rows"][0]["current_version"] is None
    equal = commit(app, actor, args)
    assert equal["rows"][0]["action"] == "unchanged"
    assert len(list_assets(app, actor, first)) == 2
    with owner.begin() as conn:
        conn.execute(text("UPDATE evaluation_jobs SET status='DONE' WHERE asset_id=:id"), {"id": asset})
    d = {**d, "firmware": "7.4.13", "last_updated": "2026-12-29T11:00:00Z"}
    updated = commit(app, actor, inputs(connection, first, site, [d]))
    assert updated["rows"][0]["action"] == "update"
    with owner.connect() as conn:
        observed = conn.execute(
            text("SELECT source,old_version,new_version FROM asset_observations WHERE asset_id=:id"),
            {"id": asset},
        ).all()
        assert observed == [("NETBOX", "7.4.9", "7.4.13")]
        assert (
            conn.scalar(
                text("SELECT count(*) FROM evaluation_jobs WHERE asset_id=:id AND status='PENDING'"),
                {"id": asset},
            )
            >= 1
        )
    update_asset_version(app, actor, first, asset, "7.4.13", "7.4.14")
    changed_local = netbox.preview_import(app, actor, **inputs(connection, first, site, [d]))
    assert changed_local["rows"][0]["action"] == "conflict" and not changed_local["can_commit"]
    wb = netbox.writeback_plan(app, actor, **link_args, generation=1, device=d)
    assert wb["can_write"] and wb["old_firmware"] == "7.4.13" and wb["new_firmware"] == "7.4.14"
    remote_divergence = netbox.writeback_plan(
        app, actor, **link_args, generation=1, device={**d, "firmware": "7.4.15"}
    )
    assert not remote_divergence["can_write"]
    remote_confirmed = {**d, "firmware": "7.4.14", "last_updated": "2026-12-29T12:00:00Z"}
    with pytest.raises(netbox.NetBoxConflict):
        netbox.confirm_writeback(
            app,
            actor,
            **link_args,
            generation=1,
            device=remote_confirmed,
            expected_version=wb["new_firmware"],
            expected_observed_at="wrong-time",
            expected_baseline=wb["baseline_firmware"],
        )
    netbox.confirm_writeback(
        app,
        actor,
        **link_args,
        generation=1,
        device=remote_confirmed,
        expected_version=wb["new_firmware"],
        expected_observed_at=wb["observed_at"],
        expected_baseline=wb["baseline_firmware"],
    )
    assert not netbox.writeback_plan(app, actor, **link_args, generation=1, device=remote_confirmed)[
        "can_write"
    ]
    with owner.connect() as conn:
        assert (
            conn.scalar(
                text(
                    "SELECT count(*) FROM audit_events WHERE object_id=:id AND "
                    "action='NETBOX_WRITEBACK_SUCCEEDED'"
                ),
                {"id": asset},
            )
            == 1
        )
        assert (
            conn.scalar(
                text(
                    "SELECT count(*) FROM audit_events WHERE object_id=:id AND "
                    "action='NETBOX_IMPORT_COMMITTED'"
                ),
                {"id": asset},
            )
            == 2
        )
    with app.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM netbox_asset_links")) == 0


def test_netbox_conflicts_mixed_batch_origin_and_tombstone(tenant_context):  # noqa:F811
    owner, app, first, second, actor, (other, _) = tenant_context
    connection = uuid4()
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE netbox_asset_links,netbox_connection_identities,netbox_configuration"))
    configure(owner, connection)
    site = create_site(app, actor, first, "Destination")
    other_site = create_site(app, actor, first, "Other site")
    outside = create_site(app, other, second, "Foreign site")
    create_asset(app, actor, first, AssetInput(site, "existing.example", "fortinet", "fortimanager", "7.4.9"))
    for incoming in (
        device(name="existing.example"),
        device(firmware=None),
        device(firmware="nonsense"),
        device(status="decommissioning"),
    ):
        plan = netbox.preview_import(app, actor, **inputs(connection, first, site, [incoming]))
        assert not plan["can_commit"] and plan["rows"][0]["action"] == "conflict"
    mixed = inputs(connection, first, site, [device(), device(102, "existing.example")])
    plan = netbox.preview_import(app, actor, **mixed)
    assert not plan["can_commit"] and {r["action"] for r in plan["rows"]} == {"create", "conflict"}
    with pytest.raises(netbox.NetBoxConflict):
        netbox.commit_import(app, actor, **mixed, approval_hash=plan["approval_hash"])
    assert len(list_assets(app, actor, first)) == 1
    d = device()
    commit(app, actor, inputs(connection, first, site, [d]))
    for changed in (
        {**d, "site_id": 99},
        {**d, "tenant_id": 99},
        {**d, "model": "Other"},
        {**d, "device_type_id": 99},
    ):
        plan = netbox.preview_import(app, actor, **inputs(connection, first, site, [changed]))
        assert not plan["can_commit"]
    assert not netbox.preview_import(app, actor, **inputs(connection, first, other_site, [d]))["can_commit"]
    reset = uuid4()
    configure(owner, reset, generation=2)
    with pytest.raises(netbox.NetBoxConflict):
        netbox.preview_import(app, actor, **inputs(reset, first, site, [d], generation=2))
    configure(owner, connection, generation=3)
    # No advisories in this fresh fixture. Simulate existing explicit permanent asset deletion.
    links = netbox.list_links(app, actor, connection_id=connection, origin=ORIGIN, tenant_id=first)
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM assets WHERE id=:asset"), {"asset": links[0]["asset_id"]})
    tombstones = netbox.list_links(app, actor, connection_id=connection, origin=ORIGIN, tenant_id=first)
    assert tombstones[0]["asset_id"] is None and tombstones[0]["tombstone"]
    assert not netbox.preview_import(app, actor, **inputs(connection, first, site, [d], generation=3))[
        "can_commit"
    ]
    other_plan = netbox.preview_import(app, other, **inputs(connection, second, outside, [d], generation=3))
    assert not other_plan["can_commit"] and other_plan["rows"][0]["asset_id"] is None
    with owner.begin() as conn:
        conn.execute(
            text("UPDATE netbox_configuration SET enabled=false,writeback_enabled=false WHERE singleton")
        )
    assert netbox.list_links(app, actor, connection_id=connection, origin=ORIGIN, tenant_id=first)[0][
        "tombstone"
    ]
    with pytest.raises(netbox.NetBoxConflict):
        netbox.preview_import(app, actor, **inputs(connection, first, site, [d], generation=3))


def test_netbox_concurrent_claim_and_non_owner_grants(tenant_context):  # noqa:F811
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from sqlalchemy.exc import DBAPIError

    owner, app, first, second, actor, (other, _) = tenant_context
    connection = uuid4()
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE netbox_asset_links,netbox_connection_identities,netbox_configuration"))
    configure(owner, connection)
    site_a = create_site(app, actor, first, "First destination")
    site_b = create_site(app, other, second, "Second destination")
    d = device()
    choices = [
        (actor, inputs(connection, first, site_a, [d])),
        (other, inputs(connection, second, site_b, [d])),
    ]
    plans = [(principal, args, netbox.preview_import(app, principal, **args)) for principal, args in choices]
    assert all(plan[2]["can_commit"] for plan in plans)
    barrier = Barrier(2)

    def claim(item):
        principal, args, plan = item
        barrier.wait(timeout=10)
        try:
            netbox.commit_import(app, principal, **args, approval_hash=plan["approval_hash"])
            return "created", args["tenant_id"]
        except netbox.NetBoxConflict:
            return "refused", args["tenant_id"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(claim, plans))
    assert sorted(result[0] for result in results) == ["created", "refused"]
    winner = next(tenant for state, tenant in results if state == "created")
    loser = second if winner == first else first
    with owner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM netbox_asset_links")) == 1
        assert conn.scalar(text("SELECT count(*) FROM assets")) == 1
    with app.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM netbox_asset_links")) == 0
        conn.execute(text("SELECT set_config('beacon.tenant_id',:id,true)"), {"id": str(loser)})
        assert conn.scalar(text("SELECT count(*) FROM netbox_asset_links")) == 0
        conn.execute(text("SELECT set_config('beacon.tenant_id',:id,true)"), {"id": str(winner)})
        assert conn.scalar(text("SELECT count(*) FROM netbox_asset_links")) == 1
        assert not conn.scalar(
            text("SELECT has_column_privilege(current_user,'netbox_asset_links','source_identity','UPDATE')")
        )
        assert not conn.scalar(text("SELECT has_table_privilege(current_user,'netbox_asset_links','DELETE')"))
        assert not conn.scalar(
            text("SELECT has_table_privilege(current_user,'netbox_connection_identities','UPDATE')")
        )
        with pytest.raises(DBAPIError), conn.begin_nested():
            conn.execute(text("UPDATE netbox_asset_links SET source_identity='{}'::jsonb"))


def test_netbox_upgrade_keeps_existing_inventory_and_manual_observation(monkeypatch):
    import os
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    raw = os.environ.get("BEACON_DATABASE_URL")
    if not raw or os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1":
        pytest.skip("isolated PostgreSQL migration lab not configured")
    url = make_url(raw)
    database = "beacon_netbox_upgrade_" + uuid4().hex
    target = url.set(database=database)
    owner = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target)
    try:
        with owner.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        monkeypatch.setenv("BEACON_DATABASE_URL", target.render_as_string(hide_password=False))
        config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        command.upgrade(config, "0123_session_policy")
        ids = {key: uuid4() for key in ("tenant", "site", "asset", "actor", "observation")}
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO tenants(id,name) VALUES(:tenant,'Synthetic existing tenant')"), ids
            )
            conn.execute(
                text("INSERT INTO sites(tenant_id,id,name) VALUES(:tenant,:site,'Synthetic existing site')"),
                ids,
            )
            conn.execute(
                text("""INSERT INTO assets(tenant_id,id,site_id,hostname,vendor,product,version,
                last_verified_at,external_id) VALUES(:tenant,:asset,:site,'existing.example','fortinet',
                'fortimanager','7.4.9',now(),'previous-cmdb-id')"""),
                ids,
            )
            conn.execute(
                text("""INSERT INTO asset_observations(tenant_id,id,asset_id,actor_id,source,
                old_version,new_version)
                VALUES(:tenant,:observation,:asset,:actor,'MANUAL','7.4.8','7.4.9')"""),
                ids,
            )
            before = {
                name: conn.scalar(text(f"SELECT row_to_json(t)::jsonb FROM {name} t"))
                for name in ("tenants", "sites", "assets", "asset_observations")
            }
        command.upgrade(config, "head")
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "0128_hpe_catalog_scope"
            after = {
                name: conn.scalar(text(f"SELECT row_to_json(t)::jsonb FROM {name} t")) for name in before
            }
            assert before == after
            for table in ("netbox_configuration", "netbox_connection_identities", "netbox_asset_links"):
                assert conn.scalar(text(f"SELECT count(*) FROM {table}")) == 0
    finally:
        engine.dispose()
        with owner.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)'))
        owner.dispose()
