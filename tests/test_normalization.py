import copy
import hashlib
import json
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from fortiwatch.fortinet import MAX_BYTES, Version, advisory_url, normalize, parse_rss, parse_rule

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures"


def envelope():
    return {
        "schema": "fortiwatch.manual-evidence.v1", "advisory_id": "FG-IR-99-001",
        "source_url": "https://fortiguard.fortinet.com/psirt/FG-IR-99-001",
        "observed_at": "2026-11-25T00:00:00Z", "provenance": "synthetic",
        "evidence": {"rows": [["FortiOS 7.4", "7.4.0 through 7.4.9", "Upgrade to 7.4.10 or above"]],
                     "notes": ["SYNTHETIC; no real advisory asserted."]},
    }


def run(doc):
    return normalize(json.dumps(doc).encode())


class RuleTests(unittest.TestCase):
    def test_numeric_ordering(self):
        self.assertLess(Version.parse("7.4.9"), Version.parse("7.4.10"))

    def test_unsupported_versions(self):
        for version in ["7.4", "7.4.3b6002", "7.4.3 build6002", "v7.4.3", "7.04.3", "-1.0.0", "7.4.3.0"]:
            with self.subTest(version=version), self.assertRaises(ValueError):
                Version.parse(version)

    def test_inclusive_endpoints_and_fix(self):
        r = parse_rule(tuple(envelope()["evidence"]["rows"][0]), "/row/0")
        self.assertEqual(r.status, "PARSED")
        self.assertTrue(r.lower_inclusive)
        self.assertTrue(r.upper_inclusive)
        self.assertEqual(r.upper, Version.parse("7.4.9"))
        self.assertEqual(r.fixed, Version.parse("7.4.10"))

    def test_exact_version(self):
        r = parse_rule(("FortiOS 7.4", "7.4.0", "Upgrade to 7.4.1 or above"), "/0")
        self.assertEqual(r.kind, "EXACT_VERSION")
        self.assertEqual(r.lower, r.upper)

    def test_all_versions_is_branch_scoped_and_no_fix_inferred(self):
        r = parse_rule(("FortiOS 6.0", "6.0 all versions", "Migrate to a fixed release"), "/0")
        self.assertEqual(r.branch, (6, 0))
        self.assertEqual(r.kind, "ALL_VERSIONS_IN_BRANCH")
        self.assertIsNone(r.fixed)
        self.assertIsNone(r.upper)

    def test_explicit_not_affected_is_a_rule_not_advisory_clearance(self):
        doc = envelope()
        doc["evidence"]["rows"] = [["FortiOS 7.4", "Not affected", "Not Applicable"]]
        result = run(doc)
        self.assertEqual(result["rules"][0]["kind"], "EXPLICIT_NOT_AFFECTED")
        self.assertEqual(result["applicability"], "UNKNOWN")

    def test_platforms_are_separate_and_edition_unspecified(self):
        for label, platform in [("FortiClientWindows", "windows"), ("FortiClientMac", "macos"),
                                ("FortiClientLinux", "linux")]:
            with self.subTest(label=label):
                r = parse_rule((label + " 7.4", "Not affected", "Not Applicable"), "/0")
                self.assertEqual(r.platform, platform)
                self.assertIsNone(r.edition)

    def test_ambiguous_aliases_and_special_platform_remain_unknown(self):
        labels = ("FortiGate", "FortiClient", "FortiClient VPN",
                  "FortiOS-6K7K", "FortiSwitchAXFixed")
        for label in labels:
            with self.subTest(label=label):
                self.assertEqual(parse_rule((label + " 7.4", "Not affected", "Not Applicable"), "/0").status,
                                 "UNKNOWN")

    def test_unsupported_rules_are_not_partially_consumed(self):
        cases = [
            ("FortiOS 7.4", "7.4.0 through 7.4.9 (except model X)", "Upgrade to 7.4.10 or above"),
            ("FortiOS 7.4", "7.4.0 through 7.6.9", "Upgrade to 7.4.10 or above"),
            ("FortiOS 7.4", "7.4.9 through 7.4.0", "Upgrade to 7.4.10 or above"),
            ("FortiOS 7.4", "7.4.0 through 7.4.9", "Upgrade to 7.6.1 or above"),
            ("FortiOS 7.4", "7.4.0 through 7.4.9", "Upgrade to 7.4.9 or above"),
            ("FortiOS 7.4", "< 7.4.10", "Upgrade to 7.4.10 or above"),
            ("FortiOS 7.4", "7.4.0, 7.4.2", "Upgrade to 7.4.10 or above"),
            ("FortiOS 7.4", "7.4 all versions", "Under investigation"),
            ("FortiOS 7.4", "Not affected", "Upgrade to 7.4.10 or above"),
            ("FortiOS 7.4", "7.4.0", "Upgrade to upcoming 7.4.1 or above"),
        ]
        for row in cases:
            with self.subTest(row=row):
                r = parse_rule(row, "/0")
                self.assertEqual(r.status, "UNKNOWN")
                self.assertEqual(r.original, row)
                self.assertIsNotNone(r.issue)

    def test_rules_are_immutable(self):
        r = parse_rule(("FortiOS 7.4", "Not affected", "Not Applicable"), "/0")
        with self.assertRaises(FrozenInstanceError):
            r.kind = "CHANGED"


class EvidenceTests(unittest.TestCase):
    def test_fixture_manifest_matches_preserved_bytes(self):
        entries = json.loads((ROOT / "docs/fixture-manifest.json").read_text())
        for entry in entries:
            with self.subTest(path=entry["path"]):
                raw = (ROOT / entry["path"]).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["raw_sha256"])

    def test_seven_official_excerpt_fixtures_with_incomplete_coverage(self):
        paths = sorted((FIXTURES / "official").glob("*.json"))
        self.assertEqual(len(paths), 7)
        for path in paths:
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                result = normalize(raw)
                self.assertEqual(result["raw_evidence"].encode(), raw)
                self.assertEqual(result["coverage"], "INCOMPLETE")
                self.assertEqual(result["applicability"], "UNKNOWN")
                self.assertIsNone(result["withdrawn"])
                self.assertTrue(result["issues"])

    def test_qualified_official_fixture_fails_closed(self):
        result = normalize((FIXTURES / "official/fg-ir-23-001.json").read_bytes())
        self.assertEqual(result["rules"][0]["status"], "UNKNOWN")

    def test_partial_advisory_retains_every_row(self):
        doc = envelope()
        doc["evidence"]["rows"].append(["Unknown Product 7.4", "Not affected", "Not Applicable"])
        result = run(doc)
        self.assertEqual(result["parse_status"], "PARTIAL")
        self.assertEqual(len(result["rules"]), 2)
        self.assertEqual(result["rules"][1]["evidence_pointer"], "/evidence/rows/1")
        self.assertEqual(result["applicability"], "UNKNOWN")

    def test_repeated_normalization_is_deterministic(self):
        self.assertEqual(run(envelope()), run(envelope()))

    def test_new_observation_preserves_revision_identity(self):
        doc = envelope()
        first = run(doc)
        doc["observed_at"] = "2026-11-26T00:00:00Z"
        second = run(doc)
        self.assertEqual(first["revision_sha256"], second["revision_sha256"])
        self.assertNotEqual(first["raw_sha256"], second["raw_sha256"])

    def test_revision_correction_retains_old_evidence(self):
        doc = envelope()
        first = run(doc)
        doc["evidence"]["rows"][0][1] = "7.4.0 through 7.4.8"
        second = run(doc)
        self.assertNotEqual(first["revision_sha256"], second["revision_sha256"])
        self.assertIn("7.4.9", first["raw_evidence"])
        self.assertIn("7.4.8", second["raw_evidence"])

    def test_withdrawal_note_never_infers_safe(self):
        doc = envelope()
        doc["evidence"]["notes"] = ["SYNTHETIC withdrawal notice"]
        result = run(doc)
        self.assertIsNone(result["withdrawn"])
        self.assertEqual(result["applicability"], "UNKNOWN")

    def test_empty_evidence_stays_unknown(self):
        doc = envelope()
        doc["evidence"]["rows"] = []
        self.assertEqual(run(doc)["parse_status"], "UNKNOWN")

    def test_invalid_envelopes_rejected(self):
        base = envelope()
        changes = [
            {"schema": "vendor-api"}, {"advisory_id": "FG-IR-99-002"},
            {"source_url": "https://evil.example/psirt/FG-IR-99-001"},
            {"observed_at": "2026-11-25"}, {"observed_at": "2026-11-25T00:00:00+01:00"},
            {"provenance": "live"}, {"provenance": []},
            {"evidence": {"rows": [["bad"]], "notes": []}},
            {"evidence": {"rows": [], "notes": "bad"}}, {"complete": True},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                run(base | change)

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            normalize(b'{"schema":"a","schema":"b"}')

    def test_oversized_json_rejected(self):
        with self.assertRaises(ValueError):
            normalize(b" " * (MAX_BYTES + 1))

    def test_too_many_rows_rejected(self):
        doc = envelope()
        doc["evidence"]["rows"] *= 501
        with self.assertRaises(ValueError):
            run(doc)

    def test_input_not_mutated(self):
        doc = envelope()
        before = copy.deepcopy(doc)
        run(doc)
        self.assertEqual(doc, before)


class LiveCsafFixtureTests(unittest.TestCase):
    def test_live_source_manifest_and_representative_export_limits(self):
        manifest = json.loads((ROOT / "docs/live-source-manifest.json").read_text())
        for entry in manifest["files"]:
            with self.subTest(path=entry["path"]):
                raw = (ROOT / entry["path"]).read_bytes()
                self.assertEqual(len(raw), entry["bytes"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["sha256"])
        csaf = json.loads((FIXTURES / "live-source/fg-ir-24-535.csaf.json").read_text())
        tracking = csaf["document"]["tracking"]
        self.assertEqual(tracking["id"], "FG-IR-24-535")
        self.assertEqual(len({v["cve"] for v in csaf["vulnerabilities"]}), 2)
        self.assertEqual(len(csaf["vulnerabilities"]), 4)
        self.assertEqual(len(tracking["revision_history"]), 1)
        detail = (FIXTURES / "live-source/fg-ir-24-535.html").read_text()
        self.assertIn("Updated Date", detail)
        self.assertIn("Mar 31, 2025", detail)
        self.assertIn("2025-02-11: Added CVE-2025-24472", detail)

    def test_original_export_identity_and_references(self):
        raw = (FIXTURES / "live-csaf/fg-ir-26-247.csaf.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "7862af5884fc2abba930493d8df2845a8c37c03ba968881c034e678a54ac6073")
        document = json.loads(raw)
        self.assertEqual(document["document"]["tracking"]["id"], "FG-IR-26-247")
        self.assertEqual(len(document["vulnerabilities"]), 5)
        self.assertTrue(all("product_status" in vuln for vuln in document["vulnerabilities"]))


class DiscoveryTests(unittest.TestCase):
    def test_synthetic_rss_deduplicates_by_advisory_id(self):
        self.assertEqual(len(parse_rss((FIXTURES / "synthetic/discovery.xml").read_bytes())), 1)

    def test_xml_entities_are_rejected(self):
        for raw in [b'<!DOCTYPE rss [<!ENTITY e SYSTEM "file:///etc/passwd">]><rss/>',
                    b'<!ENTITY e "abc"><rss/>', '<rss/>'.encode("utf-16")]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_rss(raw)

    def test_missing_link_is_not_silently_discarded(self):
        with self.assertRaises(ValueError):
            parse_rss(b"<rss><channel><item/></channel></rss>")

    def test_unexpected_urls_are_rejected(self):
        for url in ["http://www.fortiguard.com/psirt/FG-IR-99-001",
                    "https://www.fortiguard.com.evil.test/psirt/FG-IR-99-001",
                    "https://user:pw@www.fortiguard.com/psirt/FG-IR-99-001",
                    "https://www.fortiguard.com:443/psirt/FG-IR-99-001",
                    "https://www.fortiguard.com/psirt/FG-IR-99-001?redirect=elsewhere",
                    "https://www.fortiguard.com/psirt/FG-IR-99-001#fragment"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                advisory_url(url)

    def test_byte_and_item_bounds(self):
        for raw in [b" " * (MAX_BYTES + 1), b"<rss><channel>" + b"<item/>" * 501 + b"</channel></rss>"]:
            with self.assertRaises(ValueError):
                parse_rss(raw)

    def test_invalid_shape(self):
        with self.assertRaises(ValueError):
            parse_rss(b"<html><body>Unavailable</body></html>")


class CLITests(unittest.TestCase):
    def test_cli_reproducible(self):
        command = [sys.executable, "-m", "fortiwatch", "normalize",
                   str(FIXTURES / "official/fg-ir-24-535.json")]
        first = subprocess.run(command, cwd=ROOT, capture_output=True, check=True)
        second = subprocess.run(command, cwd=ROOT, capture_output=True, check=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(json.loads(first.stdout)["applicability"], "UNKNOWN")

    def test_invalid_file_has_structured_error_and_nonzero_exit(self):
        result = subprocess.run([sys.executable, "-m", "fortiwatch", "normalize", "missing.json"],
                                cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"], "INVALID_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
