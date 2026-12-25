"""Conservative, checksum-reviewed WLC AireOS evidence. No AP/controller inference."""
from __future__ import annotations

import re
from typing import Any

from fortiwatch.cisco_discovery import AIREOS_FAMILY
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX
from fortiwatch.matching import Applicability, AssetSoftware

SISF_REVISION = (
    "cisco-sa-sisf-dos-ZGwt4DdY",
    "39c74e9710ae5b7cd354eefa5ac0b3e5ee091631b674c90298888c5244673874",
)
_AUTH_REVISION = (
    "cisco-sa-wlc-auth-bypass-JRNhV4fF",
    "59d80bdfaf635f2ee2c594b3b388ce0bf56979669ac66b5baf9efeb51214bb30",
)
# The 2023 export also mentions Mobility Express; do not treat APs as WLCs.
_CBW_REVISION = (
    "cisco-sa-cbw-dos-YSmbUqX3",
    "429e71dd3a51876640fea1774be2899d81e6561a7145ab7bed8fa03d37edd004",
)
REVIEWED_AIREOS_SCOPES = {
    SISF_REVISION: ("ios", "ios_xe", "aireos", "nx-os"),
    _AUTH_REVISION: ("aireos",),
    _CBW_REVISION: ("aireos", "cisco mobility express"),
}
# 8.10.196.0 release notes enumerate these controllers; the CSAF hardware
# endpoints are series labels. Do not equate any other member of the series.
_MODELS = {
    "3504": "Cisco 3500 Series Wireless Controllers",
    "5520": "Cisco 5500 Series Wireless Controllers",
    "8540": "Cisco 8500 Series Wireless Controllers",
    "VWLC": "Cisco Virtual Wireless Controller",
    "AIR-CT3504-K9": "Cisco 3500 Series Wireless Controllers",
    "AIR-CT5520-K9": "Cisco 5500 Series Wireless Controllers",
    "AIR-CT5520-50-K9": "Cisco 5500 Series Wireless Controllers",
    "AIR-CT8540-1K-K9": "Cisco 8500 Series Wireless Controllers",
}
_RELEASE = re.compile(r"8\.([0-9]{1,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})", re.ASCII)


def aireos_release(value: str) -> tuple[int, ...] | None:
    match = _RELEASE.fullmatch(value)
    return (8, *map(int, match.groups())) if match else None


def evaluate_aireos(
    document: dict[str, Any], asset: AssetSoftware, advisory: str, digest: str,
) -> Applicability:
    key = advisory, digest

    def unknown(reason: str, pointers: tuple[str, ...] = ()) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory, digest, pointers, reason)

    if key not in REVIEWED_AIREOS_SCOPES:
        return unknown("Cisco AireOS advisory revision requires source review")
    release = aireos_release(asset.version)
    model = _MODELS.get((asset.model or "").upper())
    if release is None or release[:2] != (8, 10) or model is None:
        return unknown("Cisco AireOS requires an exact reviewed controller model and release")
    if key == _CBW_REVISION and model != _MODELS["VWLC"]:
        return unknown("This reviewed advisory covers virtual controllers and Mobility Express only")
    fixed, condition = {
        SISF_REVISION: ("8.10.196.0", "Verify IPv6 configuration on the AireOS controller"),
        _AUTH_REVISION: ("8.10.171.0", "Verify MAC filter RADIUS compatibility on the AireOS controller"),
        _CBW_REVISION: (None, "Verify Random MAC Filtering on the virtual controller"),
    }[key]
    tree = document.get("product_tree", {})
    leaves = {}
    hardware = {}
    for i, root in enumerate(tree.get("branches", [])):
        if root.get("category") != "vendor" or root.get("name") != "Cisco":
            continue
        for j, branch in enumerate(root.get("branches", [])):
            pointer = f"/product_tree/branches/{i}/branches/{j}"
            if branch.get("category") == "product_name" and branch.get("name") == model:
                hardware[branch["product"]["product_id"]] = pointer
            if branch.get("category") != "product_family" or branch.get("name") != AIREOS_FAMILY:
                continue
            for k, train in enumerate(branch.get("branches", [])):
                if train.get("category") != "product_version" or train.get("name") != "8.10":
                    continue
                for m, pack in enumerate(train.get("branches", [])):
                    if pack.get("category") == "service_pack" and pack.get("name") == asset.version:
                        leaves[pack["product"]["product_id"]] = f"{pointer}/branches/{k}/branches/{m}"
    if not hardware:
        return unknown("Cisco AireOS hardware evidence is not confirmed")
    # The reviewed, published table provides an exact fixed release only. Do
    # not infer arbitrary newer builds after the last security-supported train.
    if fixed is not None and asset.version == fixed:
        return Applicability("NOT_AFFECTED", "UNKNOWN", advisory, digest,
                             (next(iter(hardware.values())), "/document/notes/4/text"),
                             VERIFIED_RELEASE_FIX, fixed)
    if not leaves:
        return unknown("Cisco does not list this exact AireOS controller release in the reviewed source")
    for n, relationship in enumerate(tree.get("relationships", [])):
        if (relationship.get("category") != "installed_on"
                or (software := relationship.get("product_reference")) not in leaves
                or (hw := relationship.get("relates_to_product_reference")) not in hardware):
            continue
        pid = relationship["full_product_name"]["product_id"]
        for entry in document.get("vulnerabilities", []):
            if pid in entry.get("product_status", {}).get("known_affected", []):
                # A potentially vulnerable release still requires its documented configuration.
                return unknown(condition, (leaves[software], hardware[hw],
                               f"/product_tree/relationships/{n}", "/document/notes/1/text"))
    return unknown("Cisco AireOS installed-on relationship is not confirmed")
