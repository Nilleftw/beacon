"""Report fixes must be the same precise retained evidence used for assessment."""

from copy import deepcopy

import pytest
from fastapi import HTTPException

from beacon.internal_advisory_report import project_row
from beacon.report_mail import _check_data
from beacon.vendor_products import PRODUCTS


@pytest.mark.parametrize("vendor", tuple(PRODUCTS))
def test_report_mail_accepts_only_matching_area(vendor):
    body = {"kind": "internal", "vendor": vendor, "advisory_id": "synthetic", "locale": "en"}
    area = "servers" if vendor == "microsoft" else "network"
    assert _check_data(body, area) == ("internal", vendor, "synthetic", None, "en")
    with pytest.raises(HTTPException):
        _check_data(body, "network" if area == "servers" else "servers")


def test_invalid_report_vendor_type_and_unknown():
    for vendor in ("extreme", "clavister", "unrecognized", []):
        with pytest.raises(HTTPException):
            _check_data({"kind": "internal", "vendor": vendor, "advisory_id": "test",
                         "locale": "en"}, "network")


def sample(vendor="palo_alto"):
    product = "pan-os" if vendor == "palo_alto" else "aos-cx"
    advisory = "CVE-2099-111111" if vendor == "palo_alto" else "HPESBNW99999"
    url = (f"https://www.cve.org/CVERecord?id={advisory}" if vendor == "palo_alto" else
           "https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw99999.json")
    asset = {"vendor": vendor, "product": product, "version": "10.2.7-h40", "model": "PA-440",
             "site": "Synthetic", "hostname": "synthetic.example", "responsible_team": None}
    finding = {**asset, "vendor_advisory_id": advisory, "source_url": url, "source_format": "HPE_CSAF",
               "match_state": "AFFECTED", "workflow_state": "NEW", "exposure_state": "UNKNOWN",
               "evaluation_stale": False, "latest_revision_sha256": "a" * 64}
    label = "CVE List CNA" if vendor == "palo_alto" else "HPE CSAF"
    key = "cvelist_first_fixed" if vendor == "palo_alto" else "direct_first_fixed"
    finding[key] = {"source": label, "advisory": advisory, "revision": "a" * 64, "product": product,
                    "model": asset["model"], "version": "10.2.7-h42", "installed": asset["version"],
                    "platform": None, "edition": None}
    return asset, finding, key, label


@pytest.mark.parametrize("vendor", ("palo_alto", "hpe"))
def test_current_report_fix_is_bound_and_qualified(vendor):
    asset, finding, key, label = sample(vendor)
    row = project_row("Synthetic", asset, finding)
    assert row["fix"] == f"10.2.7-h42 ({label}; model compatibility not verified)"
    assert row["bucket"] == "Unresolved"
    for field in ("advisory", "revision", "product", "installed", "model", "platform", "edition", "source"):
        changed = deepcopy(finding)
        changed[key][field] = "mismatched"
        assert project_row("Synthetic", asset, changed)["fix"] == "Not confirmed", field
    for field, value in (("evaluation_stale", True), ("workflow_state", "RECHECK_PENDING"),
                         ("match_state", "UNKNOWN"), ("source_url", "https://example.test/untrusted")):
        assert project_row("Synthetic", asset, {**finding, field: value})["fix"] == "Not confirmed", field
    unaffected = project_row("Synthetic", asset, {**finding, "match_state": "NOT_AFFECTED"})
    assert (unaffected["bucket"], unaffected["fix"]) == ("Not affected", "Not applicable")


def test_pan_known_incompatibility_is_not_recommended():
    asset, finding, key, _ = sample()
    known = {"PA-440": {"compatibility_known": True, "trains": {"10.2": "10.2.8"}}}
    assert project_row("Synthetic", asset, finding, pan_models=known)["fix"] == "No compatible fix confirmed"
    finding["model"] = finding[key]["model"] = "PA-220"
    finding[key]["version"] = "11.1.1"
    assert project_row("Synthetic", asset, finding)["fix"] == "No compatible fix confirmed"
