"""Revision-bound Meraki MX/Z firmware applicability from reviewed Cisco CSAF notes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from fortiwatch.cisco_discovery import MERAKI_MR_FAMILY, MERAKI_MX_FAMILY
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX, meets_fix_floor
from fortiwatch.matching import Applicability, AssetSoftware
from fortiwatch.meraki_mr import MR_MODELS, MR_PRODUCT_ID, REVIEWED_CVES, mr_release
from fortiwatch.meraki_ms import MS_MODELS, ms_release

MERAKI_MATCHER_REVISION = "meraki-reviewed-firmware-v6"
MERAKI_PRODUCTS = frozenset({"meraki_mx", "meraki_z", "meraki_mr", "meraki_ms"})
MX_MODELS = frozenset({
    "MX64", "MX64W", "MX65", "MX65W", "MX67", "MX67C", "MX67W",
    "MX68", "MX68CW", "MX68W", "MX75", "MX84", "MX85", "MX95",
    "MX100", "MX105", "MX250", "MX400", "MX450", "MX600", "VMX",
})
Z_MODELS = frozenset({"Z3", "Z3C", "Z4", "Z4C"})
EARLY_MODEL_EXCEPTIONS = frozenset({"MX64", "MX64W", "MX65", "MX65W"})
EOL_MODELS = frozenset({"MX400", "MX600"})
MX_PRODUCT_ID = "CSAFPID-204724"
REVIEWED_MX_TREE = {"branches": [{"name": "Cisco", "category": "vendor", "branches": [{
    "name": MERAKI_MX_FAMILY, "category": "product_family",
    "product": {"name": MERAKI_MX_FAMILY + " ", "product_id": MX_PRODUCT_ID},
}]}]}
MX_HARDENING_REVISION = (
    "cisco-sa-hardening-meraki-os-drbEX9GH",
    "1e410a1ee271d9e6fb508b49cc74604b1fe628a8b6ab03dd34ca8511082fbb6b",
)
# Bound the firmware interpretation to independently documented hardware.
MX_HARDENING_SCOPE = {
    ("meraki_mx", "MX95"): ((26, 1, 1), (26, 1, 7)),
    ("meraki_z", "Z3"): ((19, 2, 1), (19, 2, 9)),
}
FIRMWARE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")


@dataclass(frozen=True)
class ReviewedMXRevision:
    cve: str
    fixed_18_1xx: tuple[int, int, int] | None
    fixed_18_2xx: tuple[int, int, int] | None
    fixed_19_1: tuple[int, int, int] | None
    prerequisite: str
    additional_cves: tuple[str, ...] = ()
    fixed_note_index: int = 4
    exact_18_trains: bool = False
    review_interval: tuple[tuple[int, int, int], tuple[int, int, int]] | None = None
    reviewed_models: frozenset[str] | None = None


REVIEWED_MX_REVISIONS = {
    ("cisco-sa-meraki-mx-vpn-dos-sM5GCfm7",
     "6b3e39696b86073f449b2c89e679451316e118b0aeb727dd3f81e24f369a67ee"):
        ReviewedMXRevision("CVE-2025-20271", (18, 107, 13), (18, 211, 6), (19, 1, 8),
                           "AnyConnect VPN with client certificate authentication"),
    ("cisco-sa-meraki-mx-vpn-dos-vNRpDvfb",
     "f62022f74b25f8b51e1a5c25099f2cbb393a605c65c51519f00534084e3b3a76"):
        ReviewedMXRevision("CVE-2025-20212", (18, 107, 12), (18, 211, 4), (19, 1, 4),
                           "AnyConnect VPN"),
    ("cisco-sa-meraki-mx-vpn-dos-by-QWUkqV7X",
     "44f892ccfd393e9619925b5cd1ea507426b3333b5d8a55437f2d0438d5f1c99a"):
        ReviewedMXRevision("CVE-2024-20509", (18, 107, 13), (18, 211, 3), None,
                           "AnyConnect VPN", exact_18_trains=True),
    ("cisco-sa-meraki-mx-vpn-dos-QTRHzG2",
     "e7655b726d934a64c4335e2dd18f53abf411d1981948fbdddfd510384d7edf22"):
        ReviewedMXRevision(
            "CVE-2024-20501", (18, 107, 12), (18, 211, 2), None, "AnyConnect VPN",
            additional_cves=("CVE-2024-20502", "CVE-2024-20498", "CVE-2024-20513",
                             "CVE-2024-20499", "CVE-2024-20500"),
            fixed_note_index=5,
            exact_18_trains=True,
        ),
    ("cisco-sa-meraki-mx-vpn-dos-vnESbgBf",
     "52c676d9f4b1e21b45ccc70203c3c0bd7ed5c745fd43ee8f88f4000a5ab3c024"):
        ReviewedMXRevision(
            "CVE-2022-20933", None, None, None, "AnyConnect VPN",
            fixed_note_index=5,
            review_interval=((17, 6, 0), (17, 10, 1)),
            reviewed_models=frozenset({"MX64", "MX65", "MX67", "MX68", "Z3", "Z3C"}),
        ),
}


def meraki_release(version: str) -> tuple[int, int, int] | None:
    match = FIRMWARE.fullmatch(version)
    if match is None:
        return None
    return int(match[1]), int(match[2]), int(match[3])


def meraki_model_supported(product: str, model: str | None) -> bool:
    models = {"meraki_mx": MX_MODELS, "meraki_z": Z_MODELS, "meraki_mr": MR_MODELS, "meraki_ms": MS_MODELS}
    return (model or "").upper() in models.get(product, frozenset())


def meraki_version_supported(product: str, version: str) -> bool:
    if product == "meraki_mr":
        return mr_release(version) is not None
    if product == "meraki_ms":
        return ms_release(version) is not None
    return product in MERAKI_PRODUCTS and meraki_release(version) is not None


def _affected_release(release: tuple[int, int, int], rule: ReviewedMXRevision) -> bool:
    if rule.review_interval is not None:
        lower, first_fixed = rule.review_interval
        return lower <= release < first_fixed
    major, minor, _ = release
    if (major == 16 and minor == 2) or major == 17:
        return True
    if major == 18 and 100 <= minor <= 199 and rule.fixed_18_1xx is not None:
        return (not rule.exact_18_trains or minor == rule.fixed_18_1xx[1]) and release < rule.fixed_18_1xx
    if major == 18 and 200 <= minor <= 299 and rule.fixed_18_2xx is not None:
        return (not rule.exact_18_trains or minor == rule.fixed_18_2xx[1]) and release < rule.fixed_18_2xx
    if major == 19 and minor == 1 and rule.fixed_19_1 is not None:
        return release < rule.fixed_19_1
    return False


def _evaluate_mx_hardening(
    document: dict[str, Any], asset: AssetSoftware, advisory_id: str, digest: str,
) -> Applicability:
    def unknown(reason: str) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, (), reason)

    window = MX_HARDENING_SCOPE.get((asset.product, (asset.model or "").upper()))
    version = meraki_release(asset.version)
    if (asset.platform is not None or asset.edition is not None
        or window is None or version is None):
        return unknown("no reviewed positive conclusion for this Meraki hardening model and release")
    fixed = meets_fix_floor(version, window[1])
    if not fixed and not window[0] <= version < window[1]:
        return unknown("no reviewed positive conclusion for this Meraki hardening model and release")
    families = [(MERAKI_MR_FAMILY, MR_PRODUCT_ID), (MERAKI_MX_FAMILY, MX_PRODUCT_ID),
                ("Cisco Meraki MV Firmware", "CSAFPID-305284")]
    expected_tree = {"branches": [{"name": "Cisco", "category": "vendor", "branches": [
        {"name": family, "category": "product_family",
         "product": {"name": family + " ", "product_id": pid}} for family, pid in families
    ]}]}
    header = document.get("document")
    if (document.get("product_tree") != expected_tree or not isinstance(header, dict)
        or header.get("csaf_version") != "2.0"):
        return unknown("unexpected Meraki hardening product identity")
    notes = header.get("notes")
    if not isinstance(notes, list) or len(notes) <= 5:
        return unknown("missing reviewed Meraki hardening notes")
    for index, title in ((1, "Vulnerable Products"), (5, "Fixed Software")):
        note = notes[index]
        if (not isinstance(note, dict) or note.get("title") != title
            or not isinstance(note.get("text"), str) or not note["text"]):
            return unknown("missing reviewed Meraki hardening notes")

    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) != len(REVIEWED_CVES):
        return unknown("unexpected Meraki hardening vulnerability list")
    pointers = [
        "/product_tree/branches/0/branches/1/product", "/document/notes/1/text", "/document/notes/5/text",
    ]
    for index, (entry, cve) in enumerate(zip(vulnerabilities, REVIEWED_CVES, strict=True)):
        expected_ids = ["CSAFPID-305284", MX_PRODUCT_ID]
        if cve == "CVE-2026-76464":
            expected_ids.append(MR_PRODUCT_ID)
        if (not isinstance(entry, dict) or entry.get("cve") != cve
            or entry.get("product_status") != {"known_affected": expected_ids}):
            return unknown("unexpected Meraki hardening CVE or product status")
        pointers.append(f"/vulnerabilities/{index}/product_status/known_affected/1")
    if fixed:
        return Applicability("NOT_AFFECTED", "UNKNOWN", advisory_id, digest, (pointers[0], pointers[2]),
                             VERIFIED_RELEASE_FIX, ".".join(map(str, window[1])))
    return Applicability("AFFECTED", "UNKNOWN", advisory_id, digest, tuple(pointers),
                         "reviewed Meraki MX firmware and per-CVE hardening evidence")


def evaluate_meraki_mx(
    document: dict[str, Any], asset: AssetSoftware, advisory_id: str, digest: str,
) -> Applicability:
    """Match only model-listed, positively evidenced releases; never infer safety."""
    def unknown(reason: str) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, (), reason)

    if (advisory_id, digest) == MX_HARDENING_REVISION:
        return _evaluate_mx_hardening(document, asset, advisory_id, digest)
    rule = REVIEWED_MX_REVISIONS.get((advisory_id, digest))
    if rule is None:
        return unknown("Meraki advisory revision requires review")
    if (asset.product not in {"meraki_mx", "meraki_z"}
        or asset.platform is not None or asset.edition is not None):
        return unknown("unsupported Meraki asset qualifiers")
    if not meraki_model_supported(asset.product, asset.model):
        return unknown("Meraki model is missing or outside the reviewed product scope")
    release = meraki_release(asset.version)
    if release is None:
        return unknown("unsupported Meraki installed firmware grammar")
    model = (asset.model or "").upper()
    if rule.reviewed_models is not None and model not in rule.reviewed_models:
        return unknown("Meraki model is outside this revision's reviewed scope")
    if model in EARLY_MODEL_EXCEPTIONS and release < (17, 6, 0):
        return unknown("Meraki model-specific AnyConnect firmware restriction")
    # EOL ceilings differ. Avoid extrapolating beyond their common 16.2 row.
    if model in EOL_MODELS and release != (16, 2, 0):
        return unknown("Meraki end-of-life model firmware scope is unresolved")
    floors = ([rule.review_interval[1]] if rule.review_interval is not None
              else [rule.fixed_18_1xx, rule.fixed_18_2xx, rule.fixed_19_1])
    fixed = next((floor for floor in floors if floor is not None
                  and meets_fix_floor(release, floor)), None)
    affected = _affected_release(release, rule)
    if not affected and fixed is None:
        return unknown("no reviewed positive conclusion for this Meraki firmware release")

    header = document.get("document")
    if (document.get("product_tree") != REVIEWED_MX_TREE or not isinstance(header, dict)
        or header.get("csaf_version") != "2.0"):
        return unknown("unexpected reviewed Meraki CSAF identity")
    notes = header.get("notes")
    if not isinstance(notes, list) or len(notes) <= rule.fixed_note_index:
        return unknown("missing reviewed Meraki firmware evidence")
    for index, title in ((1, "Vulnerable Products"), (rule.fixed_note_index, "Fixed Software")):
        note = notes[index]
        if (not isinstance(note, dict) or note.get("title") != title
            or not isinstance(note.get("text"), str) or not note["text"]):
            return unknown("missing reviewed Meraki firmware evidence")
    vulnerabilities = document.get("vulnerabilities")
    expected_cves = (rule.cve, *rule.additional_cves)
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) != len(expected_cves):
        return unknown("unexpected reviewed Meraki CVE or product status")
    pointers = [
        "/product_tree/branches/0/branches/0/product",
        "/document/notes/1/text",
        f"/document/notes/{rule.fixed_note_index}/text",
    ]
    for index, (entry, cve) in enumerate(zip(vulnerabilities, expected_cves, strict=True)):
        if (not isinstance(entry, dict) or entry.get("cve") != cve
            or entry.get("product_status") != {"known_affected": [MX_PRODUCT_ID]}):
            return unknown("unexpected reviewed Meraki CVE or product status")
        pointers.append(f"/vulnerabilities/{index}/product_status/known_affected/0")
    if not affected and fixed is not None:
        return Applicability("NOT_AFFECTED", "UNKNOWN", advisory_id, digest, (pointers[0], pointers[2]),
                             VERIFIED_RELEASE_FIX, ".".join(map(str, fixed)))
    return Applicability(
        "AFFECTED", "UNKNOWN", advisory_id, digest, tuple(pointers),
        f"reviewed Meraki model and affected firmware; exposure requires {rule.prerequisite}",
    )
