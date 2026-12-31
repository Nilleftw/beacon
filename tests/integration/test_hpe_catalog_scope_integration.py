"""Disposable PostgreSQL verification of restricted HPE catalog model scopes."""
import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from beacon import hpe_catalog
from tools.vendor_catalog_worker import synchronize

pytestmark = pytest.mark.integration


def test_hpe_catalog_exact_scope_failure_retention_and_selection():
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog owner/source PostgreSQL URLs not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    catalog = {"vendor": "hpe", "models": [
        {"product": "AOS-CX", "name": "JL665A", "compatibility_known": True,
         "release_count": 1, "compatibility_source": hpe_catalog.URLS[0]}],
        "releases": [{"product": "AOS-CX", "version": "10.13.1000", "models": ["JL665A"]}]}

    def select(products):
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='hpe'"))
            conn.execute(text("""UPDATE vendor_product_settings SET products=:products,
                excluded_products=NULL,generation=generation+1 WHERE vendor='hpe'"""),
                         {"products": products})

    try:
        select(["aos-s"])
        assert not synchronize(source, lambda: pytest.fail("AOS-S fetched catalog"), vendor="hpe")
        select(["aos-cx"])
        assert synchronize(source, lambda: catalog, vendor="hpe")
        with owner.begin() as conn:
            assert conn.scalar(text("""SELECT count(*) FROM device_models WHERE vendor='hpe'
                AND family='AOS-CX' AND name='JL665A'""")) == 1
            retained = conn.scalar(text("SELECT payload FROM vendor_catalog_snapshots WHERE vendor='hpe'"))
        with source.begin() as conn:
            assert not conn.scalar(text(
                "SELECT has_table_privilege(current_user,'public.device_models','INSERT')"))
            assert not conn.scalar(text(
                "SELECT has_table_privilege(current_user,'public.assets','SELECT')"))
        for family, name in [("AOS-CX", "S0G02A"), ("AOS-Switch (AOS-S)", "JL665A"),
                             ("AOS-CX", "R0X31A"), ("AOS-CX", "Unknown")]:
            with pytest.raises(DBAPIError), source.begin() as conn:
                conn.execute(text("SELECT seed_public_network_models('hpe',:family,CAST(:names AS jsonb))"),
                             {"family": family, "names": '["' + name + '"]'})
        select(["aos-cx"])
        def fail():
            raise ValueError("Malformed source")
        assert not synchronize(source, fail, vendor="hpe")
        with owner.begin() as conn:
            assert conn.execute(text(
                "SELECT state,payload FROM vendor_catalog_snapshots WHERE vendor='hpe'")).one() == (
                    "failed", retained)
        select(["aos-s"])
        assert not synchronize(source, lambda: pytest.fail("AOS-S refreshed prior catalog"), vendor="hpe")
        with owner.begin() as conn:
            assert conn.scalar(text(
                "SELECT payload FROM vendor_catalog_snapshots WHERE vendor='hpe'")) == retained
    finally:
        owner.dispose()
        source.dispose()
