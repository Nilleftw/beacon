"""Revision-bound MS applicability from explicit vendor prose, not MR product IDs."""

from __future__ import annotations

import re
from typing import Any, Literal

from fortiwatch.cisco_discovery import MERAKI_MR_FAMILY, MERAKI_MX_FAMILY
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX, meets_fix_floor
from fortiwatch.matching import Applicability, AssetSoftware
from fortiwatch.meraki_mr import MR_PRODUCT_ID, REVIEWED_CVES

MSReview = Literal["legacy", "hardening"]
REVIEWED_MS_REVISIONS: dict[tuple[str, str], MSReview] = {
    ("cisco-sa-20181107-meraki",
     "21f839a68d9c429a7258537ce7482d70f329c8ea72e777b664d2743310d27eb4"): "legacy",
    ("cisco-sa-hardening-meraki-os-drbEX9GH",
     "1e410a1ee271d9e6fb508b49cc74604b1fe628a8b6ab03dd34ca8511082fbb6b"): "hardening",
}
MS_FAMILY = "Cisco Meraki MS Series Switches"
MS_LEGACY_CVE = "CVE-2018-0284"
MS_LEGACY_POINTERS = ("/document/notes/1/text", "/document/notes/4/text", "/vulnerabilities/0/cve")
MS_HARDENING_POINTERS = ("/document/notes/1/text", "/document/notes/5/text")

# Limited native MS model/firmware combinations, not a complete hardware matrix.
MS220_MODELS = frozenset({
    "MS220-8", "MS220-8P", "MS220-24", "MS220-24P", "MS220-48", "MS220-48LP", "MS220-48FP",
})
MS200_MODELS = frozenset({
    "MS210-24", "MS210-24P", "MS210-48", "MS210-48LP", "MS210-48FP",
    "MS225-24", "MS225-24P", "MS225-48", "MS225-48LP", "MS225-48FP",
    "MS250-24", "MS250-24P",
})
MS120_MODELS = frozenset({
    "MS120-8", "MS120-8LP", "MS120-8FP", "MS120-24", "MS120-24P",
    "MS120-48", "MS120-48LP", "MS120-48FP",
})
MS350_MODELS = frozenset({"MS350-24", "MS350-24P", "MS350-48LP", "MS350-48FP"})
MS_LEGACY_MODELS = MS220_MODELS | MS200_MODELS | MS120_MODELS | MS350_MODELS
MS_MODERN_MODELS = (MS_LEGACY_MODELS - MS220_MODELS) | frozenset({
    "MS125-24", "MS125-24P", "MS125-48", "MS125-48LP", "MS125-48FP",
    "MS130-24", "MS130-24P", "MS130-48", "MS130-48P",
    "MS355-24X", "MS355-48X", "MS410-16", "MS410-32", "MS425-16", "MS425-32", "MS450-32",
})
MS_MODELS = MS_LEGACY_MODELS | MS_MODERN_MODELS
MS_FIRMWARE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:\.(0|[1-9][0-9]{0,3}))?")


def ms_release(version: str) -> tuple[int, ...] | None:
    match = MS_FIRMWARE.fullmatch(version)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)


def _note(document: dict[str, Any], index: int, title: str) -> str:
    header = document.get("document")
    notes = header.get("notes") if isinstance(header, dict) else None
    if not isinstance(notes, list) or index >= len(notes):
        return ""
    note = notes[index]
    if not isinstance(note, dict) or note.get("title") != title or not isinstance(note.get("text"), str):
        return ""
    return " ".join(note["text"].split())


def reviewed_ms_scope(document: dict[str, Any], advisory_id: str, digest: str) -> MSReview | None:
    """Recognize only reviewed revision-specific explicit source statements."""
    scope = REVIEWED_MS_REVISIONS.get((advisory_id, digest))
    header = document.get("document")
    if scope is None or not isinstance(header, dict) or header.get("csaf_version") != "2.0":
        return None
    families = [(MERAKI_MR_FAMILY, MR_PRODUCT_ID)]
    if scope == "hardening":
        families.extend([
            (MERAKI_MX_FAMILY, "CSAFPID-204724"), ("Cisco Meraki MV Firmware", "CSAFPID-305284"),
        ])
    tree = {"branches": [{"name": "Cisco", "category": "vendor", "branches": [
        {"name": name, "category": "product_family", "product": {"name": name + " ", "product_id": pid}}
        for name, pid in families
    ]}]}
    if document.get("product_tree") != tree:
        return None
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not all(isinstance(item, dict) for item in vulnerabilities):
        return None
    vulnerable = _note(document, 1, "Vulnerable Products")
    if scope == "legacy":
        fixed = _note(document, 4, "Fixed Software")
        if (len(vulnerabilities) == 1 and vulnerabilities[0].get("cve") == MS_LEGACY_CVE
            and vulnerabilities[0].get("product_status") == {"known_affected": [MR_PRODUCT_ID]}
            and "MR devices MS devices MX devices" in vulnerable
            and "local status page feature is enabled" in vulnerable
            and "Meraki MS MS 9 firmware - 9.37 or later MS 10 firmware - 10.20 or later" in fixed):
            return scope
    else:
        fixed = _note(document, 5, "Fixed Software")
        expected_statuses = [
            {"known_affected": ["CSAFPID-305284", "CSAFPID-204724"]
             + ([MR_PRODUCT_ID] if cve == "CVE-2026-76464" else [])}
            for cve in REVIEWED_CVES
        ]
        if (tuple(item.get("cve") for item in vulnerabilities) == REVIEWED_CVES
            and [item.get("product_status") for item in vulnerabilities] == expected_statuses
            and "Meraki MS Series Switches" in vulnerable
            and "regardless of device configuration" in vulnerable
            and "Cisco Meraki MS Series Switch Software Release First Fixed Release 17.2 18.1.9 18.1 18.1.9"
                in fixed):
            return scope
    return None


def _legacy_affected(model: str, release: tuple[int, ...]) -> bool:
    if model not in MS_LEGACY_MODELS or len(release) != 2:
        return False
    if model in MS120_MODELS and release < (9, 36):
        return False
    return ((release[0] == 9 and release < (9, 37))
            or (release[0] == 10 and release < (10, 20)))


def _hardening_affected(model: str, release: tuple[int, ...]) -> bool:
    if model not in MS_MODERN_MODELS or len(release) != 3:
        return False
    return release[:2] == (17, 2) or (release[:2] == (18, 1) and release < (18, 1, 9))


def evaluate_meraki_ms(
    document: dict[str, Any], asset: AssetSoftware, advisory_id: str, digest: str,
) -> Applicability:
    def unknown(reason: str) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, (), reason)

    if asset.product != "meraki_ms" or asset.platform is not None or asset.edition is not None:
        return unknown("unsupported Meraki MS identity or qualifiers")
    scope = reviewed_ms_scope(document, advisory_id, digest)
    if scope is None:
        return unknown("Meraki MS advisory revision or prose scope requires review")
    model = (asset.model or "").upper()
    release = ms_release(asset.version)
    if release is None:
        return unknown("unsupported Meraki MS installed firmware grammar")
    if scope == "legacy" and _legacy_affected(model, release):
        return Applicability(
            "AFFECTED", "UNKNOWN", advisory_id, digest, MS_LEGACY_POINTERS,
            "reviewed MS firmware and single-CVE vendor prose; exposure requires the local status page",
        )
    if scope == "hardening" and _hardening_affected(model, release):
        return Applicability(
            "AFFECTED", "UNKNOWN", advisory_id, digest, MS_HARDENING_POINTERS,
            "reviewed MS affected firmware at advisory level; per-CVE attribution "
            "and asset severity unresolved",
        )
    if scope == "legacy" and model in MS_LEGACY_MODELS and len(release) == 2:
        for floor in ((9, 37), (10, 20)):
            if meets_fix_floor(release, floor, train_components=1):
                return Applicability(
                    "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, MS_LEGACY_POINTERS[:2],
                    VERIFIED_RELEASE_FIX, ".".join(map(str, floor)),
                )
    if scope == "hardening" and model in MS_MODERN_MODELS and meets_fix_floor(release, (18, 1, 9)):
        return Applicability(
            "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, MS_HARDENING_POINTERS,
            VERIFIED_RELEASE_FIX, "18.1.9",
        )
    return unknown("no reviewed positive conclusion for this Meraki MS model and release")
