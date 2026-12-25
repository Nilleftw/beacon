"""Synthetic family-only CSAF shaped like Cisco's CVE-2025-20131 advisory."""
import hashlib
import json
from dataclasses import asdict
from unittest.mock import Mock
from uuid import uuid4

import pytest

from fortiwatch import cisco_ise
from fortiwatch.cisco_db import BACKFILL_FAMILIES
from fortiwatch.cisco_discovery import lists_cisco_families
from fortiwatch.cisco_matching import cisco_finding_metadata, cisco_matched_cve_indices, evaluate_cisco
from fortiwatch.cisco_product_scope import derive_cisco_scope
from fortiwatch.cisco_source import verify_document
from fortiwatch.csv_import import HEADER, _parse_rows, assessment_warnings
from fortiwatch.findings import _fingerprint
from fortiwatch.matching import AssetSoftware
from fortiwatch.workflow_status import current_workflow_state, decision_bucket

ID = "cisco-sa-ise-test"
FAMILY = "Cisco Identity Services Engine Software"


@pytest.fixture
def reviewed(monkeypatch: pytest.MonkeyPatch) -> bytes:
    raw = json.dumps({
        "document": {"csaf_version": "2.0", "tracking": {"id": ID, "status": "final"},
                     "notes": [{}, {"text": "All configurations"}, {}, {},
                               {"text": "First fixed: 3.1 P10, 3.2 P7, 3.3 P3"}]},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
            "category": "product_family", "name": FAMILY,
            "product": {"name": FAMILY + " ", "product_id": "CSAFPID-111903"},
        }]}]},
        "vulnerabilities": [{"cve": "CVE-2025-20131", "product_status": {
            "known_affected": ["CSAFPID-111903"]}}],
    }).encode()
    monkeypatch.setattr(cisco_ise, "REVIEWED_UPLOAD", (ID, hashlib.sha256(raw).hexdigest()))
    return raw


def test_csv_to_ise_evidence_and_decision(reviewed: bytes) -> None:
    checksum = f"{hashlib.sha512(reviewed).hexdigest()}  {ID}.json".encode()
    identity = verify_document(reviewed, checksum, f"2025/{ID}.json")
    assert lists_cisco_families(json.loads(reviewed), BACKFILL_FAMILIES)
    assert derive_cisco_scope(ID, reviewed) == ["ise"]
    csv = ",".join(HEADER) + "\n" + "".join(
        f"{uuid4()},node,Cisco,Cisco ISE,{version},,,\n"
        for version in ("3.3 P2", "3.3 Patch 3", "3.3")
    )
    rows, problems, count = _parse_rows(Mock(), uuid4(), csv.encode())
    assert not problems and count == 3
    assert [(w.row, w.code) for w in assessment_warnings(rows)] == [(4, "UNSUPPORTED_VERSION_FORMAT")]
    assert rows[1][1].version == "3.3 Patch 3"
    results = [evaluate_cisco(reviewed, AssetSoftware(a.product, a.version)) for _, a in rows]
    assert [r.state for r in results] == ["AFFECTED", "NOT_AFFECTED", "UNKNOWN"]
    first = results[0]
    assert first.revision_sha256 == identity["sha256"]
    assert first.fixed_version == results[1].fixed_version == "3.3 P3"
    assert first.evidence_pointers == (
        "/product_tree/branches/0/branches/0/product/product_id",
        "/document/notes/1/text", "/document/notes/4/text",
        "/vulnerabilities/0/product_status/known_affected/0",
    )
    metadata = cisco_finding_metadata(reviewed, ID)
    assert cisco_matched_cve_indices(metadata, "ise", list(first.evidence_pointers)) == {0}
    assert decision_bucket(first.state, False, "NEW") == "OPEN"
    original, corrected = [_fingerprint(asdict(row)) for _, row in rows[:2]]
    assert original == _fingerprint({**asdict(rows[0][1]), "vendor": "cisco"})
    event = {"revision_sha256": first.revision_sha256, "asset_fingerprint": original,
             "state": "ACCEPTED_RISK"}
    assert current_workflow_state(event, first.revision_sha256, corrected, False) == "NEEDS_REVIEW"


@pytest.mark.parametrize(("version", "state"), [
    ("3.1P9", "AFFECTED"), ("3.1 Patch 10", "NOT_AFFECTED"), ("3.2 P6", "AFFECTED"),
    ("3.2P8", "NOT_AFFECTED"), ("3.4 P1", "UNKNOWN"), ("3.3.0.430", "UNKNOWN"),
    ("3.3 P03", "UNKNOWN"), ("3.3 P2 hotfix", "UNKNOWN"), ("3.3 P0", "UNKNOWN"),
])
def test_patch_scope(reviewed: bytes, version: str, state: str) -> None:
    assert evaluate_cisco(reviewed, AssetSoftware(FAMILY, version)).state == state


def test_unreviewed_scope(reviewed: bytes) -> None:
    for product in ("ISE-PIC", "Cisco ISE Passive Identity Connector", "Catalyst Center", "ios_xe"):
        assert evaluate_cisco(reviewed, AssetSoftware(product, "3.3 P2")).state == "UNKNOWN"
    for changed in (reviewed.replace(b"All configurations", b"Requires SAML"),
                    reviewed.replace(b"known_affected", b"fixed"), reviewed + b" "):
        for version in ("3.3 P2", "3.3 P3"):
            assert evaluate_cisco(changed, AssetSoftware("ise", version)).state == "UNKNOWN"
