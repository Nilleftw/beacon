"""Reviewed Cisco ISE CSAF evidence, independent of Software Checker."""
from __future__ import annotations

import re
from typing import Any

from fortiwatch.cisco_discovery import ISE_FAMILY
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX, meets_fix_floor
from fortiwatch.matching import Applicability

REVIEWED_UPLOAD = (
    "cisco-sa-ise-file-upload-qksX6C8g",
    "b9599e03a14b86a48bf59a28d90227af8f7de28a9cde0679a6212a1082ab5b7f",
)
_SAML = (
    "cisco-sa-ise-auth-bypass-mVfKVQAU",
    "5e708bccb4283a4fcf3680785de9c0c15ce8c838c99f61392ecaa0d91879ea14",
)
_RCE = (
    "cisco-sa-ise-unauth-rce-ZAd2GnJ6",
    "b0e80814efb72f2e07699d835fb208c1a7a65b133cfd97ad653a74a231d4b732",
)
_MULTI = (
    "cisco-sa-ise-multi-3VpsXOxO",
    "f52c7923582f9c62cce555d4901bb2f6fc5006a48e0ccc2b9474a58d6ebffaef",
)
_XSS = (
    "cisco-sa-ise-xss-9TDh2kx",
    "d2a95b4af7f9abd8f14f73700f03ac080244d0710fbb8070ff7feb7877518e58",
)
_XSS2 = (
    "cisco-sa-ise-xss-Uz9VWRQ",
    "25c0b22d5b872b2e9a1f1d345f844ab950ba029c315a9deab13d172698136cc1",
)
_FIRST_PATCH = {1: 10, 2: 7, 3: 3}
_PATCH = re.compile(r"3\.([1-5])(?:\.0)?(?: ?P| Patch )([1-9][0-9]?)", re.ASCII | re.IGNORECASE)
_PID = "CSAFPID-111903"


def ise_release(raw: str) -> tuple[int, int, int] | None:
    match = _PATCH.fullmatch(raw)
    return (3, int(match[1]), int(match[2])) if match else None


def reviewed_ise(advisory: str, digest: str) -> bool:
    return (advisory, digest) in {REVIEWED_UPLOAD, _RCE, _MULTI, _XSS, _XSS2, _SAML}


def ise_only(document: dict[str, Any]) -> bool:
    """Route only the closed, single-family form, including conditional advisories."""
    tree = {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
        "category": "product_family", "name": ISE_FAMILY,
        "product": {"name": ISE_FAMILY + " ", "product_id": _PID},
    }]}]}
    entries = document.get("vulnerabilities")
    return (document.get("product_tree") == tree and isinstance(entries, list) and bool(entries)
            and all(isinstance(v, dict) and v.get("product_status") == {"known_affected": [_PID]}
                    for v in entries))


def _status_pointers(document: dict[str, Any], pid: str, cves: set[str]) -> tuple[str, ...]:
    return tuple(f"/vulnerabilities/{i}/product_status/known_affected/{j}"
                 for i, entry in enumerate(document.get("vulnerabilities", []))
                 if entry.get("cve") in cves
                 for j, product in enumerate(entry.get("product_status", {}).get("known_affected", []))
                 if product == pid)


def _exact_ise_patch(document: dict[str, Any], installed: tuple[int, int, int]) -> tuple[str, str] | None:
    matches = []
    for i, root in enumerate(document.get("product_tree", {}).get("branches", [])):
        if (root.get("category"), root.get("name")) != ("vendor", "Cisco"):
            continue
        for j, family in enumerate(root.get("branches", [])):
            if (family.get("category"), family.get("name")) != ("product_family", ISE_FAMILY):
                continue
            for k, branch in enumerate(family.get("branches", [])):
                if (branch.get("category"), branch.get("name")) != ("product_version", f"3.{installed[1]}"):
                    continue
                for n, node in enumerate(branch.get("branches", [])):
                    if (node.get("category") == "service_pack"
                            and ise_release(node.get("name", "")) == installed
                            and node.get("product", {}).get("name") == node.get("name")):
                        matches.append((node["product"]["product_id"],
                                        f"/product_tree/branches/{i}/branches/{j}/"
                                        f"branches/{k}/branches/{n}/product"))
    return matches[0] if len(matches) == 1 else None


def evaluate_ise(document: dict[str, Any], version: str, advisory: str, digest: str) -> Applicability:
    key = advisory, digest

    def unknown(reason: str, pointers: tuple[str, ...] = ()) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory, digest, pointers, reason)

    if key == _SAML and ise_only(document):
        return unknown("Verify Cisco ISE user creation via SAML SSO with an external identity provider",
                       ("/document/notes/1/text",))
    if not reviewed_ise(*key) or (key == REVIEWED_UPLOAD and not ise_only(document)):
        return unknown("Cisco ISE product, configuration and patch scope require source review")
    installed = ise_release(version)
    if installed is None:
        return unknown("Cisco ISE requires an explicit patch on a reviewed release")
    _, minor, _ = installed
    pointers: tuple[str, ...]
    status: tuple[str, ...]
    if key == REVIEWED_UPLOAD:
        pointers = ("/product_tree/branches/0/branches/0/product/product_id",
                    "/document/notes/1/text", "/document/notes/4/text")
        floors = _FIRST_PATCH
        status = ("/vulnerabilities/0/product_status/known_affected/0",)
    elif key in {_RCE, _MULTI}:
        pointers = ("/product_tree/branches/0/branches/0/product/product_id",
                    "/document/notes/1/text", "/document/notes/5/text")
        floors = {3: 7, 4: 2}
        if minor in {1, 2}:
            if key == _RCE:
                return Applicability("NOT_AFFECTED", "UNKNOWN", advisory, digest, pointers,
                                     "Cisco documents this ISE release as not vulnerable")
            return unknown("Verify IP Access Restriction feature; Cisco requires migration for this release",
                           pointers)
        cves = ({"CVE-2025-20281", "CVE-2025-20337"} | ({"CVE-2025-20282"} if minor == 4 else set())
                if key == _RCE else {"CVE-2025-20283", "CVE-2025-20284"})
        status = _status_pointers(document, _PID, cves)
    else:
        pointers = ("/document/notes/1/text", "/document/notes/4/text")
        floors = {2: 8, 3: 5, 4: 1} if key == _XSS else {3: 12, 4: 7, 5: 4}
        if key == _XSS and minor == 5:
            return Applicability("NOT_AFFECTED", "UNKNOWN", advisory, digest, pointers,
                                 "Cisco documents this ISE release as not vulnerable")
        exact = _exact_ise_patch(document, installed)
        status = ()
        if exact:
            pid, pointer = exact
            pointers = (*pointers, pointer)
            status = _status_pointers(document, pid, {"CVE-2026-20076", "CVE-2026-20309"})
        if minor not in floors and status:
            return Applicability("AFFECTED", "UNKNOWN", advisory, digest, (*pointers, *status),
                                 "Cisco lists this ISE patch as affected; migration is required")
    patch = floors.get(minor)
    if patch is None:
        return unknown("Cisco ISE patch branch requires source review", pointers)
    fixed = f"3.{minor} P{patch}"
    if meets_fix_floor(installed, (3, minor, patch)):
        if key in {_XSS, _XSS2} and status:  # Never override an explicit affected status.
            return unknown("Conflicting Cisco ISE affected and fixed evidence", (*pointers, *status))
        return Applicability("NOT_AFFECTED", "UNKNOWN", advisory, digest, pointers,
                             VERIFIED_RELEASE_FIX, fixed)
    if not status:
        return unknown("No exact Cisco ISE affected patch evidence", pointers)
    return Applicability("AFFECTED", "UNKNOWN", advisory, digest, (*pointers, *status),
                         f"Cisco ISE patch precedes the first fixed release {fixed}", fixed)
