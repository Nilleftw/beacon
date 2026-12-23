"""Exercise inventory filters against a real PostgreSQL database and RLS role."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, delete, insert

from fortiwatch.db import Asset, PrincipalGrant, Site, Tenant
from fortiwatch.inventory import TrustedPrincipal, list_asset_page


@pytest.mark.integration
def test_inventory_search_and_sort_are_tenant_scoped_before_pagination() -> None:
    admin_url = os.environ.get("FORTIWATCH_DATABASE_URL")
    app_url = os.environ.get("FORTIWATCH_APP_DATABASE_URL")
    if not admin_url or not app_url:
        pytest.skip("requires the isolated PostgreSQL integration environment")
    admin = create_engine(admin_url)
    app = create_engine(app_url)
    tenant, other = uuid4(), uuid4()
    principal = TrustedPrincipal(uuid4())
    site_a, site_b, other_site = uuid4(), uuid4(), uuid4()
    try:
        with admin.begin() as connection:
            connection.execute(insert(Tenant), [
                {"id": tenant, "name": "Synthetic inventory search"},
                {"id": other, "name": "Synthetic other inventory"},
            ])
            connection.execute(insert(PrincipalGrant).values(
                tenant_id=tenant, principal_id=principal.id, role="viewer",
            ))
            connection.execute(insert(Site), [
                {"tenant_id": tenant, "id": site_a, "name": "Alpha"},
                {"tenant_id": tenant, "id": site_b, "name": "Beta"},
                {"tenant_id": other, "id": other_site, "name": "Other"},
            ])
            connection.execute(insert(Asset), [
                dict(tenant_id=owner, id=uuid4(), site_id=site, hostname=hostname,
                     vendor=vendor, product=product, version="1.2.3",
                     last_verified_at=datetime.now(UTC),
                     responsible_team={"alpha.example": "Zulu Ops",
                                       "beta.example": "Alpha Ops",
                                       "zulu-other.example": "Other Ops"}.get(hostname))
                for owner, site, hostname, vendor, product in [
                    (tenant, site_b, "alpha.example", "fortinet", "fortios"),
                    (tenant, site_a, "beta.example", "fortinet", "fortimanager"),
                    (tenant, site_a, "zulu.example", "cisco", "iosxe"),
                    (other, other_site, "zulu-other.example", "other-vendor", "other-product"),
                ]
            ])
        first = list_asset_page(app, principal, tenant, limit=1)
        assert first["total"] == 3
        assert first["items"][0]["hostname"] == "alpha.example"
        assert first["options"] == [
            {"vendor": "cisco", "product": "iosxe"},
            {"vendor": "fortinet", "product": "fortimanager"},
            {"vendor": "fortinet", "product": "fortios"},
        ]
        search = list_asset_page(app, principal, tenant, limit=1, search="ZULU.EXAMPLE")
        assert search["total"] == 1
        assert search["items"][0]["hostname"] == "zulu.example"
        assert list_asset_page(app, principal, tenant, search="%")["total"] == 0
        filtered = list_asset_page(app, principal, tenant, vendor="fortinet", product="fortimanager")
        assert filtered["total"] == 1
        assert filtered["items"][0]["hostname"] == "beta.example"
        multi = list_asset_page(
            app, principal, tenant, limit=1, offset=1,
            vendors=("fortinet", "cisco", "other-vendor"),
            software=(("fortinet", "fortimanager"), ("cisco", "iosxe"),
                      ("other-vendor", "other-product")),
            site_ids=(site_a, other_site),
        )
        assert multi["total"] == 2
        assert multi["items"][0]["hostname"] == "zulu.example"
        assert list_asset_page(app, principal, tenant, site_id=site_b, site_ids=(site_a,))["total"] == 0
        with pytest.raises(ValueError):
            list_asset_page(app, principal, tenant, vendors=("fortinet",) * 26)
        scoped = list_asset_page(app, principal, tenant, site_id=site_b)
        assert scoped["total"] == 1
        assert scoped["options"] == [{"vendor": "fortinet", "product": "fortios"}]
        descending = list_asset_page(app, principal, tenant, limit=1, direction="desc")
        assert descending["items"][0]["hostname"] == "zulu.example"
        site_sorted = list_asset_page(app, principal, tenant, limit=1, sort="site")
        assert site_sorted["items"][0]["hostname"] == "beta.example"
        software_sorted = list_asset_page(app, principal, tenant, limit=1, sort="software")
        assert software_sorted["items"][0]["vendor"] == "cisco"
        team_sorted = list_asset_page(app, principal, tenant, limit=1, sort="team")
        assert team_sorted["items"][0]["responsible_team"] == "Alpha Ops"
        for filters in ({"search": "Ops"}, {"team": "Ops"}):
            assert list_asset_page(app, principal, tenant, limit=1, **filters)["total"] == 2
        empty_page = list_asset_page(app, principal, tenant, offset=10)
        assert empty_page["items"] == []
        assert empty_page["total"] == 3
        with pytest.raises(PermissionError):
            list_asset_page(app, principal, other)
        with pytest.raises(ValueError):
            list_asset_page(app, principal, tenant, sort="invalid")
    finally:
        with admin.begin() as connection:
            for model in (Asset, Site, PrincipalGrant):
                connection.execute(delete(model).where(model.tenant_id.in_((tenant, other))))
            connection.execute(delete(Tenant).where(Tenant.id.in_((tenant, other))))
        app.dispose()
        admin.dispose()
