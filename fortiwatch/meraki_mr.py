"""Reviewed MR firmware trains and CVE-specific evidence."""

from __future__ import annotations

import re
from typing import Any

from fortiwatch.cisco_discovery import MERAKI_MR_FAMILY, MERAKI_MX_FAMILY
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX, meets_fix_floor
from fortiwatch.matching import Applicability, AssetSoftware

REVIEWED_MR_REVISIONS = {
    ("cisco-sa-hardening-meraki-os-drbEX9GH",
     "1e410a1ee271d9e6fb508b49cc74604b1fe628a8b6ab03dd34ca8511082fbb6b"),
}
MR_PRODUCT_ID = "CSAFPID-204723"
REVIEWED_CVES = (
    "CVE-2026-76463", "CVE-2026-76464", "CVE-2026-76467", "CVE-2026-76468",
    "CVE-2026-76469", "CVE-2026-76470", "CVE-2026-76472",
)
# Conservative subset of documented hardware cohorts.
WAVE2_MODELS = frozenset({"MR42", "MR42E", "MR52", "MR53", "MR53E", "MR74", "MR84"})
MR31_MODELS = frozenset({"MR45", "MR55"})
MODERN_MODELS = frozenset({"MR36", "MR44", "MR46", "MR56", "MR57", "MR76", "MR86"})
MR_MODELS = WAVE2_MODELS | MR31_MODELS | MODERN_MODELS
MR_FIRMWARE = re.compile(
    r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:\.(0|[1-9][0-9]{0,3}))?"
)


def mr_release(version: str) -> tuple[int, int, int, int] | None:
    match = MR_FIRMWARE.fullmatch(version)
    if match is None:
        return None
    return int(match[1]), int(match[2]), int(match[3]), int(match[4] or "0")


def _affected_release(model: str, release: tuple[int, int, int, int]) -> bool:
    train = release[:2]
    if train == (30, 7):
        return model in WAVE2_MODELS and release < (30, 7, 3, 0)
    if train == (31, 1):
        return model in MR31_MODELS and release < (31, 1, 8, 1)
    if train == (32, 2):
        return model in MODERN_MODELS and release < (32, 2, 5, 0)
    if train == (33, 1):
        return model in MODERN_MODELS and release < (33, 1, 3, 0)
    return False


def evaluate_meraki_mr(
    document: dict[str, Any], asset: AssetSoftware, advisory_id: str, digest: str,
) -> Applicability:
    def unknown(reason: str) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, (), reason)

    if (advisory_id, digest) not in REVIEWED_MR_REVISIONS:
        return unknown("Meraki MR advisory revision requires review")
    if asset.product != "meraki_mr" or asset.platform is not None or asset.edition is not None:
        return unknown("unsupported Meraki MR identity or qualifiers")
    model = (asset.model or "").upper()
    release = mr_release(asset.version)
    if model not in MR_MODELS or release is None:
        return unknown("no reviewed positive conclusion for this Meraki MR model and release")
    affected = _affected_release(model, release)
    fixed = next((floor for floor, models in (
        ((30, 7, 3, 0), WAVE2_MODELS), ((31, 1, 8, 1), MR31_MODELS),
        ((32, 2, 5, 0), MODERN_MODELS), ((33, 1, 3, 0), MODERN_MODELS),
    ) if model in models and meets_fix_floor(release, floor)), None)
    if not affected and fixed is None:
        return unknown("no reviewed positive conclusion for this Meraki MR model and release")

    expected = [(MERAKI_MR_FAMILY, MR_PRODUCT_ID),
                (MERAKI_MX_FAMILY, "CSAFPID-204724"), ("Cisco Meraki MV Firmware", "CSAFPID-305284")]
    tree = {"branches": [{"name": "Cisco", "category": "vendor", "branches": [
        {"name": family, "category": "product_family",
         "product": {"name": family + " ", "product_id": pid}} for family, pid in expected
    ]}]}
    header = document.get("document")
    if (document.get("product_tree") != tree or not isinstance(header, dict)
        or header.get("csaf_version") != "2.0"):
        return unknown("unexpected reviewed Meraki MR CSAF identity")
    notes = header.get("notes")
    if not isinstance(notes, list) or len(notes) <= 5:
        return unknown("missing reviewed Meraki MR firmware evidence")
    for index, title in ((1, "Vulnerable Products"), (5, "Fixed Software")):
        note = notes[index]
        if (not isinstance(note, dict) or note.get("title") != title
            or not isinstance(note.get("text"), str) or not note["text"]):
            return unknown("missing reviewed Meraki MR firmware evidence")

    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) != len(REVIEWED_CVES):
        return unknown("unexpected reviewed Meraki MR vulnerability list")
    for index, entry in enumerate(vulnerabilities):
        if not isinstance(entry, dict) or entry.get("cve") != REVIEWED_CVES[index]:
            return unknown("unexpected reviewed Meraki MR CVE identity")
        expected_ids = ["CSAFPID-305284", "CSAFPID-204724"]
        if index == 1:
            expected_ids.append(MR_PRODUCT_ID)
        if entry.get("product_status") != {"known_affected": expected_ids}:
            return unknown("unexpected reviewed Meraki MR CVE or product status")
    if not affected and fixed is not None:
        digits = fixed if fixed[3] else fixed[:3]
        return Applicability(
            "NOT_AFFECTED", "UNKNOWN", advisory_id, digest,
            ("/product_tree/branches/0/branches/0/product", "/document/notes/5/text"),
            VERIFIED_RELEASE_FIX, ".".join(map(str, digits)),
        )
    return Applicability(
        "AFFECTED", "UNKNOWN", advisory_id, digest,
        ("/product_tree/branches/0/branches/0/product", "/document/notes/1/text",
         "/document/notes/5/text", "/vulnerabilities/1/product_status/known_affected/2"),
        "reviewed Meraki MR model and affected firmware for CVE-2026-76464",
    )
