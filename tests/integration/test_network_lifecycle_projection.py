"""Synthetic PostgreSQL catalog projection, retained status and exact device scope."""

import json

import pytest
from sqlalchemy import text
from test_tenant_isolation import tenant_context  # noqa:F401

from beacon.inventory import AssetInput, create_asset, create_site, list_assets
from beacon.network_lifecycle import JUNIPER_HARDWARE_URLS, UI_LIFECYCLE_URL
from beacon.vendor_catalog import LIFECYCLE, public_network_model_evidence

pytestmark = pytest.mark.integration


def test_exact_public_model_lifecycle_projection(tenant_context, monkeypatch):  # noqa:F811
    owner, app, first, second, actor, (other, _) = tenant_context
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
    payload = {
        "palo_alto": {"models": [{"name": "PA-220", "end_of_support": "2028-01-31",
            "end_of_sale": "2023-01-31", "vendor_last_supported_train": "10.2",
            "support_source": LIFECYCLE}]},
        "juniper": {"models": [{"name": "MX150", "product": "Junos OS", "vendor_eol": False,
            "end_of_support": "2028-06-30", "end_of_sale": "2023-06-30",
            "support_source": JUNIPER_HARDWARE_URLS[0]}]},
        "ubiquiti": {"models": [{"name": "UAP-AC", "product": "UniFi Access Points",
            "vendor_lifecycle": "legacy",
            "support_source": UI_LIFECYCLE_URL, "compatibility_known": False},
            {"name": "US-L2-24-POE", "product": "UniFi Switches", "vendor_lifecycle": "vintage",
             "support_source": UI_LIFECYCLE_URL, "compatibility_known": False}]},
        "netgate": {"models": [{"name": "Synthetic-NG", "product": "pfSense Plus",
            "hardware_eol": "2026-01-01",
            "hardware_eos": "2024-01-01", "hardware_eol_source": "https://docs.netgate.com/"}]},
    }
    with owner.begin() as conn:
        for vendor, data in payload.items():
            conn.execute(text("""INSERT INTO vendor_catalog_snapshots(vendor,state,payload,success_at)
                VALUES (:vendor,'failed',CAST(:payload AS jsonb),now())
                ON CONFLICT(vendor) DO UPDATE SET payload=EXCLUDED.payload,state='failed'"""),
                         {"vendor": vendor, "payload": json.dumps(data)})
    site = create_site(app, actor, first, "Synthetic lifecycle site")
    foreign = create_site(app, other, second, "Hidden site")
    for vendor, product, model, version in (
        ("palo_alto", "pan-os", "PA-220", "10.2.7-h42"),
        ("juniper", "junos os", "MX150", "23.4R1"),
        ("juniper", "junos os", "MX150-variant", "23.4R1"),
        ("ubiquiti", "unifi access points", "UAP-AC", "6.0.1"),
        ("ubiquiti", "unifi switches", "US-L2-24-POE", "6.0.1"),
    ):
        create_asset(app, actor, first, AssetInput(
            site, model.lower() + ".example", vendor, product, version, model=model))
    create_asset(app, other, second, AssetInput(foreign, "outside.example", "juniper", "junos os",
                                               "23.4R1", model="MX150"))
    rows = {r["model"]: r for r in list_assets(app, actor, first)}
    assert len(rows) == 5
    assert rows["PA-220"]["model_lifecycle"]["vendor_last_supported_train"] == "10.2"
    assert rows["MX150"]["model_lifecycle"]["end_of_support"] == "2028-06-30"
    assert rows["MX150"]["model_lifecycle"]["catalog_state"] == "failed"  # retained, not a fresh lookup
    assert not rows["MX150-variant"].get("model_lifecycle", {}).get("end_of_support")
    assert rows["UAP-AC"]["model_lifecycle"]["vendor_lifecycle"] == "legacy"
    assert rows["US-L2-24-POE"]["model_lifecycle"]["vendor_lifecycle"] == "vintage"
    assert all("end_of_support" not in rows[name]["model_lifecycle"] for name in ("UAP-AC", "US-L2-24-POE"))
    with app.connect() as conn:
        evidence = public_network_model_evidence(conn)
    netgate = evidence["netgate", "pfSense Plus", "synthetic-ng"]
    assert netgate["state"] == "unverified" and netgate["hardware_eol"] == "2026-01-01"
    assert "end_of_support" not in netgate and "firmware_end_of_support" not in netgate
