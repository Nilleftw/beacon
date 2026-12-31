import hashlib
import json

import pytest

from beacon import cvelist, junos_space
from beacon.matching import AssetSoftware
from beacon.vendor_products import ProductPolicy, catalog_kind, validate


def test_product_scope_and_assessment_revision():
    assert validate("juniper", ["junos space"]) == ["junos space"]
    assert catalog_kind("juniper", "junos space") == "none"
    assert not ProductPolicy(frozenset({"junos os"})).includes("juniper", ["junos space"])
    assert cvelist.assessment_revision("juniper", "Junos Space").endswith(":junos-space-base-v1")
    assert cvelist.assessment_revision("juniper", "Junos OS") == cvelist.CVE_MATCHER_REVISION


@pytest.mark.parametrize("cutoff", ("24.1R4", "24.1R5"))
def test_reviewed_base_release_scope(monkeypatch, cutoff):
    cve = "CVE-2099-99999"
    cna = {"affected": [{"vendor": "Juniper Networks", "product": "Junos Space",
                         "versions": [{"version": "0", "lessThan": cutoff,
                                       "versionType": "semver", "status": "affected"}],
                         "defaultStatus": "unaffected"}]}
    digest = hashlib.sha256(json.dumps(
        cna, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()).hexdigest()
    monkeypatch.setitem(junos_space.REVIEWED, cve, (digest, cutoff))
    raw = json.dumps({"dataType":"CVE_RECORD","dataVersion":"5.1",
                      "cveMetadata":{"cveId":cve,"state":"PUBLISHED",
                                     "datePublished":"2026-01-01T12:00:00Z",
                                     "dateUpdated":"2026-01-01T12:00:00Z"},
                      "containers":{"cna":cna}}).encode()
    record = cvelist.parse(raw)
    assert cvelist.products(record) == {"juniper":{"junos space"}}
    def assess(v, p="Junos Space", platform=None):
        return cvelist.evaluate(record, "juniper", AssetSoftware(p,v,platform=platform))
    for value in ("23.1R1","24.1R3"):
        assert assess(value).state == "AFFECTED"
        assert assess(value).fixed_version == cutoff
    assert assess(cutoff).state == "NOT_AFFECTED"
    assert assess("26.1R1").state == "NOT_AFFECTED"
    assert assess("24.1R4").state == ("AFFECTED" if cutoff.endswith("5") else "NOT_AFFECTED")
    for value in ("24.1R3.1","24.1R3-S1","24.1R5-EVO","24.1R4 Patch V4","24.1","24.1R01"):
        assert assess(value).state == "UNKNOWN"
    for other in ("Junos OS","Junos OS Evolved","Junos Space Security Director","Policy Enforcer"):
        assert assess("24.1R3",other).state == "UNKNOWN"
    assert assess("24.1R3",platform="unknown").state == "UNKNOWN"
    record.cna["affected"][0]["versions"][0]["lessThan"] = "24.1R6"
    assert assess("24.1R3").state == "UNKNOWN"
