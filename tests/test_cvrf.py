"""Synthetic reductions of the checked Fortinet CVRF wire format."""

import hashlib
from pathlib import Path

import pytest

from fortiwatch import matching
from fortiwatch.cvrf import normalize_cvrf
from fortiwatch.fortinet import Version
from fortiwatch.source_sync import fetch_official, store_raw

ADVISORY = "FG-IR-21-165"
URL = f"https://fortiguard.fortinet.com/psirt/cvrf/{ADVISORY}"
XML = (Path(__file__).resolve().parent / "fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml").read_bytes()


def test_exact_product_branch_and_status_reference_are_preserved(tmp_path):
    advisory = normalize_cvrf(XML, URL)
    assert advisory.issues == ()
    assert advisory.advisory_id == ADVISORY
    entry, = advisory.vulnerabilities
    assert entry.cves == ("CVE-2026-900099", "CVE-2026-900100")
    status, = entry.statuses
    assert status.product_id == "opaque-id"
    assert status.pointer == "/cvrf:cvrfdoc/Vulnerability[1]/ProductStatuses/Status[1]/ProductID[1]"
    assert status.assertion == "Known Affected"
    assert status.product is not None and status.product.product == "fortimanager"
    assert status.product.version == Version(7, 0, 2)
    digest, created = store_raw(tmp_path, ADVISORY, URL, XML, "cvrf", "INCOMPLETE")
    assert digest == advisory.sha256 == hashlib.sha256(XML).hexdigest() and created
    assert (tmp_path / "cvrf" / ADVISORY / f"{digest}.xml").read_bytes() == XML


@pytest.mark.parametrize(("old", "new"), [
    (b"FortiManager 7.0.2", b"FortiManager Cloud 7.0.2"),
    (b"FortiManager 7.0.2", b"FortiManager 7.0.3"),
    (b"Name=\"7.0.2\"", b"Name=\"7.0.2-build1000\""),
    (b"<ProductID>opaque-id</ProductID>", b"<ProductID>FortiManager-7.0.2</ProductID>"),
    (b"</FullProductName>",
     b"</FullProductName><FullProductName ProductID='opaque-id'>duplicate</FullProductName>"),
])
def test_inconsistent_or_ambiguous_product_ids_remain_unresolved(old, new):
    advisory = normalize_cvrf(XML.replace(old, new), URL)
    status, = advisory.vulnerabilities[0].statuses
    assert status.product is None and len(advisory.issues) == 1


@pytest.mark.parametrize("raw", [
    b"<!DOCTYPE cvrfdoc [<!ENTITY test 'synthetic'>]>" + XML,
    XML.replace(b"Final", b"Draft"),
    XML.replace(ADVISORY.encode(), b"FG-IR-21-166"),
])
def test_rejects_entities_drafts_and_wrong_advisory_identity(raw):
    with pytest.raises(ValueError):
        normalize_cvrf(raw, URL)


@pytest.mark.parametrize("bad_url", [
    URL.replace("fortiguard.fortinet.com", "example.test"),
    URL.replace("https://", "http://"),
    URL + "?extra=1",
])
def test_transport_rejects_untrusted_cvrf_urls_before_network(bad_url):
    with pytest.raises(ValueError):
        fetch_official(bad_url, "cvrf")


def test_reviewed_cvrf_release_stays_bound_to_product_version_and_revision(monkeypatch):
    digest = hashlib.sha256(XML).hexdigest()
    asset = matching.AssetSoftware("fortimanager", "7.0.2")
    monkeypatch.setattr(matching, "REVIEWED_CVRF_REVISIONS", frozenset())
    assert matching.evaluate_cvrf(XML, URL, asset).state == "UNKNOWN"
    monkeypatch.setattr(matching, "REVIEWED_CVRF_RELEASES",
                        frozenset({(ADVISORY, digest, "fortimanager", Version(7, 0, 2))}))
    result = matching.evaluate_cvrf(XML, URL, asset)
    assert result.state == "AFFECTED" and result.exposure == "UNKNOWN"
    assert result.evidence_pointers
    assert matching.evaluate_cvrf(XML + b" ", URL, asset).state == "UNKNOWN"
    other = matching.AssetSoftware("fortimanager", "7.0.3")
    assert matching.evaluate_cvrf(XML, URL, other).state == "UNKNOWN"
    assert matching.evaluate_cvrf(XML, URL, matching.AssetSoftware("fortimail", "7.0.2")).state == "UNKNOWN"
