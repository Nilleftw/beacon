"""Retirement is a requirement, not a bypass for permission or retention rules."""

import pytest

from fortiwatch.inventory_lifecycle import InventoryAction, InventoryState, inventory_action_error


@pytest.mark.parametrize(("action", "state", "role", "expected"), [
    ("delete", InventoryState(False), "admin", "OBJECT_ACTIVE"),
    ("delete", InventoryState(True), "analyst", "FORBIDDEN"),
    ("delete", InventoryState(True, has_references=True), "admin", "HISTORY_OR_DEPENDENCIES"),
    ("delete", InventoryState(True), "admin", None),
    ("retire", InventoryState(False, has_active_children=True), "admin", "ACTIVE_DEPENDENCIES"),
    ("retire", InventoryState(False, has_references=True), "analyst", None),
    ("retire", InventoryState(False), "viewer", "FORBIDDEN"),
    ("restore", InventoryState(False), "admin", "OBJECT_ACTIVE"),
    ("restore", InventoryState(True), "analyst", None),
    ("edit", InventoryState(True), "admin", "OBJECT_RETIRED"),
])
def test_inventory_lifecycle_rules(
    action: InventoryAction, state: InventoryState, role: str, expected: str | None,
) -> None:
    assert inventory_action_error(action, state, role=role) == expected


@pytest.mark.integration
def test_site_retirement_uses_grants_and_preserves_audit() -> None:
    import os
    from uuid import uuid4

    from sqlalchemy import create_engine, insert, select, text

    from fortiwatch.db import AuditEvent, PrincipalGrant, Site, Tenant
    from fortiwatch.inventory import AssetConflict, TrustedPrincipal, change_site, list_sites
    from fortiwatch.msp_overview import msp_overview

    admin_url = os.environ.get("FORTIWATCH_DATABASE_URL")
    app_url = os.environ.get("FORTIWATCH_APP_DATABASE_URL")
    if not admin_url or not app_url:
        pytest.skip("requires isolated PostgreSQL")
    admin, app = create_engine(admin_url), create_engine(app_url)
    tenant, other_tenant, site, other_site = (uuid4() for _ in range(4))
    analyst, viewer = TrustedPrincipal(uuid4()), TrustedPrincipal(uuid4())
    try:
        # An earlier migration round trip recreates retired_at, including its ACL.
        # Apply the same column-only test grant to the recreated column.
        role = app.url.username
        assert role and role.replace("_", "").isalnum()
        with admin.begin() as conn:
            conn.execute(text(f'GRANT UPDATE (retired_at) ON sites TO "{role}"'))
            conn.execute(insert(Tenant), [
                {"id": tenant, "name": "Lifecycle workspace"},
                {"id": other_tenant, "name": "Other workspace"},
            ])
            conn.execute(insert(PrincipalGrant), [
                {"tenant_id": tenant, "principal_id": analyst.id, "role": "analyst"},
                {"tenant_id": tenant, "principal_id": viewer.id, "role": "viewer"},
            ])
            conn.execute(insert(Site), [
                {"tenant_id": tenant, "id": site, "name": "Wrong name"},
                {"tenant_id": other_tenant, "id": other_site, "name": "Other site"},
            ])
        with pytest.raises(PermissionError):
            change_site(app, viewer, tenant, site, "retire", "Wrong name", False)
        with pytest.raises(LookupError):
            change_site(app, analyst, tenant, other_site, "retire", "Other site", False)
        change_site(app, analyst, tenant, site, "edit", "Wrong name", False, "Corrected name")
        with pytest.raises(AssetConflict, match="SITE_CHANGED"):
            change_site(app, analyst, tenant, site, "retire", "Wrong name", False)
        change_site(app, analyst, tenant, site, "retire", "Corrected name", False)
        assert not list_sites(app, analyst, tenant)
        assert not msp_overview(app, analyst, 25, 0, "")["items"]
        assert msp_overview(app, analyst, 25, 0, "", True)["items"][0]["site_id"] == site
        change_site(app, analyst, tenant, site, "restore", "Corrected name", True)
        assert list_sites(app, analyst, tenant) == [{"id": site, "name": "Corrected name"}]
        with admin.begin() as conn:
            assert set(conn.scalars(select(AuditEvent.action).where(AuditEvent.object_id == site))) == {
                "SITE_RENAMED", "SITE_RETIRED", "SITE_RESTORED",
            }
    finally:
        # The test runner tears down this isolated DB. Audit rows are immutable.
        admin.dispose()
        app.dispose()


@pytest.mark.integration
def test_retired_inventory_removal_does_not_remove_active_or_referenced_rows() -> None:
    import os
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    from sqlalchemy import create_engine, insert, select, text

    from fortiwatch.db import Asset, AssetObservation, AuditEvent, PrincipalGrant, Site, Tenant
    from fortiwatch.inventory import (
        AssetConflict,
        AssetInput,
        TrustedPrincipal,
        change_asset_retirement,
        change_site,
        create_asset,
        list_asset_page,
        remove_retired_inventory,
        update_asset_version,
    )

    admin_url = os.environ.get("FORTIWATCH_DATABASE_URL")
    app_url = os.environ.get("FORTIWATCH_APP_DATABASE_URL")
    if not admin_url or not app_url:
        pytest.skip("requires isolated PostgreSQL")
    owner, app = create_engine(admin_url), create_engine(app_url)
    tenant, other_tenant, site, other_site = (uuid4() for _ in range(4))
    administrator, analyst = TrustedPrincipal(uuid4()), TrustedPrincipal(uuid4())
    now = datetime.now(UTC)
    role = app.url.username
    assert role and role.replace("_", "").isalnum()
    try:
        # The integration runner destroys this disposable database after the suite.
        with owner.begin() as conn:
            conn.execute(text(f'GRANT DELETE ON sites, assets TO "{role}"'))
            conn.execute(insert(Tenant), [
                {"id": tenant, "name": "Synthetic deletion tests"},
                {"id": other_tenant, "name": "Synthetic other tenant"},
            ])
            conn.execute(insert(PrincipalGrant), [
                {"tenant_id": tenant, "principal_id": administrator.id, "role": "admin"},
                {"tenant_id": tenant, "principal_id": analyst.id, "role": "analyst"},
            ])
            conn.execute(insert(Site), [
                {"tenant_id": tenant, "id": site, "name": "Mistaken site", "retired_at": None},
                {"tenant_id": other_tenant, "id": other_site, "name": "Other site", "retired_at": now},
            ])
        asset = create_asset(app, administrator, tenant, AssetInput(
            site, "mistaken.example", "synthetic", "unmapped", "1.0",
        ))
        with pytest.raises(AssetConflict, match="ACTIVE_DEPENDENCIES"):
            change_site(app, administrator, tenant, site, "retire", "Mistaken site", False)
        with pytest.raises(AssetConflict, match="OBJECT_ACTIVE"):
            remove_retired_inventory(app, administrator, tenant, "asset", asset, now, "mistaken.example")
        with app.begin() as conn:
            conn.execute(text("SELECT set_config('fortiwatch.tenant_id', :tenant, true)"),
                         {"tenant": str(tenant)})
            # Direct app-role DML must also fail against active rows under RLS.
            direct = conn.execute(Asset.__table__.delete().where(Asset.id == asset))
            assert direct.rowcount == 0
        change_asset_retirement(app, administrator, tenant, asset, "retire")
        assert list_asset_page(app, administrator, tenant)["items"] == []
        archived = list_asset_page(app, administrator, tenant, retired=True)["items"][0]
        retired_at = archived["retired_at"]
        with pytest.raises(PermissionError):
            remove_retired_inventory(app, analyst, tenant, "asset", asset, retired_at, "mistaken.example")
        with pytest.raises(AssetConflict, match="OBJECT_CHANGED"):
            remove_retired_inventory(app, administrator, tenant, "asset", asset, retired_at, "wrong.example")
        with pytest.raises(AssetConflict, match="OBJECT_CHANGED"):
            remove_retired_inventory(app, administrator, tenant, "asset", asset,
                                     retired_at - timedelta(seconds=1), "mistaken.example")
        change_site(app, administrator, tenant, site, "retire", "Mistaken site", False)
        with owner.connect() as conn:
            site_retired = conn.scalar(select(Site.retired_at).where(Site.id == site))
            assert site_retired is not None
        with pytest.raises(AssetConflict, match="HISTORY_OR_DEPENDENCIES"):
            remove_retired_inventory(app, administrator, tenant, "site", site, site_retired, "Mistaken site")
        with pytest.raises(LookupError):
            remove_retired_inventory(app, administrator, tenant, "site", other_site, now, "Other site")
        remove_retired_inventory(app, administrator, tenant, "asset", asset, retired_at, "mistaken.example")
        remove_retired_inventory(app, administrator, tenant, "site", site, site_retired, "Mistaken site")
        retained_site = uuid4()
        with owner.begin() as conn:
            conn.execute(insert(Site).values(tenant_id=tenant, id=retained_site, name="Retained site"))
        retained = create_asset(app, administrator, tenant, AssetInput(
            retained_site, "retained.example", "synthetic", "unmapped", "1.0",
        ))
        update_asset_version(app, administrator, tenant, retained, "1.0", "1.1")
        change_asset_retirement(app, administrator, tenant, retained, "retire")
        retained_at = list_asset_page(app, administrator, tenant, retired=True)["items"][0]["retired_at"]
        with pytest.raises(AssetConflict, match="HISTORY_OR_DEPENDENCIES"):
            remove_retired_inventory(
                app, administrator, tenant, "asset", retained, retained_at, "retained.example",
            )
        with owner.connect() as conn:
            assert conn.scalar(select(AssetObservation.asset_id).where(AssetObservation.asset_id == retained))
            assert not conn.scalar(select(Asset.id).where(Asset.id == asset))
            assert not conn.scalar(select(Site.id).where(Site.id == site))
            assert conn.scalar(select(Site.id).where(Site.id == other_site)) == other_site
            assert set(conn.scalars(select(AuditEvent.action).where(
                AuditEvent.object_id.in_((site, asset)),
            ))) >= {"ASSET_RETIRED", "ASSET_REMOVED", "SITE_RETIRED", "SITE_REMOVED"}
    finally:
        app.dispose()
        owner.dispose()


@pytest.mark.integration
def test_synthetic_pilot_checks_policies_before_provisioning() -> None:
    import os
    from secrets import token_urlsafe

    import psycopg

    from tools.run_local_demo import APP_ROLE, _grant_app_role

    owner_url = os.environ.get("FORTIWATCH_DATABASE_URL")
    if not owner_url:
        pytest.skip("requires isolated PostgreSQL")
    _grant_app_role(owner_url, token_urlsafe(24))
    with psycopg.connect(owner_url.replace("postgresql+psycopg://", "postgresql://", 1)) as conn:
        result = conn.execute("SELECT has_table_privilege(%s, 'assets', 'DELETE')", (APP_ROLE,)).fetchone()
        assert result == (True,)
