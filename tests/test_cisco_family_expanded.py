"""Synthetic regression inputs for the new checksum-gated Cisco reviews."""
import hashlib
import json
from pathlib import Path

from fortiwatch import cisco_ise
from fortiwatch.cisco_aireos import REVIEWED_AIREOS_SCOPES, evaluate_aireos
from fortiwatch.cisco_db import _unchanged_archive
from fortiwatch.cisco_discovery import AIREOS_FAMILY
from fortiwatch.cisco_ios import REVIEWED_IOS_MODEL_SCOPES, REVIEWED_IOS_XE_EXCLUDED_MODELS
from fortiwatch.cisco_matching import evaluate_cisco
from fortiwatch.matching import AssetSoftware


def _document(advisory, cves=(), product_tree=None):
    return {"document": {"tracking": {"id": advisory, "status": "final"}, "csaf_version": "2.0",
                         "notes": [{}, {"title": "Vulnerable Products", "text": "Synthetic scope"},
                                   {"text": "Synthetic exclusions"}, {}, {}, {}]},
            "product_tree": product_tree or {},
            "vulnerabilities": [{"cve": cve, "product_status": {"known_affected": [pid]}}
                                for cve, pid in cves]}


def _raw(document):
    return json.dumps(document).encode()


def test_ise_rce_branch_and_cve_specificity(monkeypatch):
    advisory = "cisco-sa-ise-synthetic-rce"
    raw = _raw(_document(advisory, [(cve, "CSAFPID-111903") for cve in (
        "CVE-2025-20281", "CVE-2025-20282", "CVE-2025-20337")]))
    monkeypatch.setattr(cisco_ise, "_RCE", (advisory, hashlib.sha256(raw).hexdigest()))
    for version, state, fix, count in (("3.3 P6", "AFFECTED", "3.3 P7", 2),
                                        ("3.3 P7", "NOT_AFFECTED", "3.3 P7", 0),
                                        ("3.4 P1", "AFFECTED", "3.4 P2", 3),
                                        ("3.4 P2", "NOT_AFFECTED", "3.4 P2", 0),
                                        ("3.2 P1", "NOT_AFFECTED", None, 0),
                                        ("3.3", "UNKNOWN", None, 0), ("3.5 P1", "UNKNOWN", None, 0)):
        result = evaluate_cisco(raw, AssetSoftware("ise", version))
        assert (result.state, result.fixed_version) == (state, fix)
        assert sum("known_affected" in p for p in result.evidence_pointers) == count
    assert evaluate_cisco(raw + b" ", AssetSoftware("ise", "3.3 P6")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ISE-PIC", "3.3 P6")).state == "UNKNOWN"


def test_ise_exact_patch_branch(monkeypatch):
    advisory = "cisco-sa-ise-synthetic-xss"
    tree = {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
        "category": "product_family", "name": cisco_ise.ISE_FAMILY, "branches": [{
            "category": "product_version", "name": "3.1", "branches": [{
                "category": "service_pack", "name": "3.1.0 p1",
                "product": {"product_id": "patch-one", "name": "3.1.0 p1"},
            }],
        }],
    }]}]}
    raw = _raw(_document(advisory, [("CVE-2026-20076", "patch-one")], tree))
    monkeypatch.setattr(cisco_ise, "_XSS", (advisory, hashlib.sha256(raw).hexdigest()))
    result = evaluate_cisco(raw, AssetSoftware("ise", "3.1 Patch 1"))
    assert result.state == "AFFECTED" and result.fixed_version is None
    assert evaluate_cisco(raw, AssetSoftware("ise", "3.1 Patch 2")).state == "UNKNOWN"


def test_aireos_exact_model_and_configuration():
    advisory, digest = next(iter(REVIEWED_AIREOS_SCOPES))
    tree = {"branches": [{"category": "vendor", "name": "Cisco", "branches": [
        {"category": "product_name", "name": "Cisco 5500 Series Wireless Controllers",
         "product": {"product_id": "hardware"}},
        {"category": "product_family", "name": AIREOS_FAMILY, "branches": [{
            "category": "product_version", "name": "8.10", "branches": [{
                "category": "service_pack", "name": "8.10.190.0", "product": {"product_id": "software"},
            }],
        }]},
    ]}], "relationships": [{"category": "installed_on", "product_reference": "software",
                               "relates_to_product_reference": "hardware",
                               "full_product_name": {"product_id": "installed"}}]}
    document = _document(advisory, [("CVE-2025-20191", "installed")], tree)
    actual = evaluate_aireos(document, AssetSoftware("aireos", "8.10.190.0", model="AIR-CT5520-K9"),
                             advisory, digest)
    assert actual.state == "UNKNOWN" and "IPv6" in actual.reason
    fixed = evaluate_aireos(document, AssetSoftware("aireos", "8.10.196.0", model="5520"), advisory, digest)
    assert fixed.state == "NOT_AFFECTED" and fixed.fixed_version == "8.10.196.0"
    for version, model in (("8.10.197.0", "5520"), ("8.10.196.0", None), ("8.10.196.0", "C9800-40-K9")):
        assert evaluate_aireos(document, AssetSoftware("aireos", version, model=model),
                               advisory, digest).state == "UNKNOWN"


def test_exact_exclusion_does_not_clear_unknown_models(monkeypatch):
    advisory = "cisco-sa-synthetic-hardware"
    raw = _raw(_document(advisory))
    key = advisory, hashlib.sha256(raw).hexdigest()
    monkeypatch.setitem(REVIEWED_IOS_MODEL_SCOPES, key, frozenset({("ios_xe", "C9200-24P", "17.9.4")}))
    monkeypatch.setitem(REVIEWED_IOS_XE_EXCLUDED_MODELS, key, frozenset({"C9800-40-K9"}))
    result = evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4", model="C9800-40-K9"))
    assert result.state == "NOT_AFFECTED" and result.fixed_version is None
    for model in (None, "C9300-48P"):
        assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4", model=model)).state == "UNKNOWN"


def test_replay_archive_must_be_unique_and_valid(tmp_path: Path):
    advisory = "cisco-sa-synthetic-archive"
    path = f"2026/{advisory}.json"
    raw = _raw(_document(advisory))
    digest = hashlib.sha256(raw).hexdigest()
    directory = tmp_path / "cisco" / path[:-5]
    directory.mkdir(parents=True)
    candidate = directory / f"{digest}.json"
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {advisory}.json".encode()
    candidate.write_bytes(raw)
    candidate.with_suffix(".sha512").write_bytes(checksum)
    assert _unchanged_archive(tmp_path, path) == (raw, checksum)
    candidate.write_bytes(raw + b" ")
    assert _unchanged_archive(tmp_path, path) is None
    candidate.write_bytes(raw)
    (directory / ("a" * 64 + ".json")).write_bytes(raw)
    assert _unchanged_archive(tmp_path, path) is None
