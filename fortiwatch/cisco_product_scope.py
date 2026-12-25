"""Conservative Cisco family routing, not a software applicability verdict."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from fortiwatch.cisco_aireos import REVIEWED_AIREOS_SCOPES
from fortiwatch.cisco_discovery import IOS_FAMILY, IOS_XE_FAMILY
from fortiwatch.cisco_firewall import (
    FIREWALL_PRODUCTS,
    REVIEWED_CLOSED_ASA_POSITIVES,
    REVIEWED_FIREWALL_REVISIONS,
    InstalledOn,
    firewall_relationships,
)
from fortiwatch.cisco_ise import ise_only, reviewed_ise
from fortiwatch.cisco_source import MAX_DOCUMENT_BYTES, PUBLISHED_CSAF_STATES, _json
from fortiwatch.meraki_matching import (
    MX_MODELS,
    MX_PRODUCT_ID,
    REVIEWED_MX_REVISIONS,
    REVIEWED_MX_TREE,
    Z_MODELS,
)
from fortiwatch.meraki_ms import reviewed_ms_scope

_FAMILY = {IOS_FAMILY: "ios", IOS_XE_FAMILY: "ios_xe"}
_CATEGORIES = ("vendor", "product_family", "product_version", "service_pack")

# Mixed product trees are routing evidence only after byte-exact scope review.
_MIXED_FIREWALL_IOS = frozenset({
    ("cisco-sa-asa-ftd-ios-dos-kPEpQGGK",
     "687f1472fa1da75b4785edf975fd2a66a2e620c09c0fda62c744dd9fe3711ce9"),
})
_FIREWALL_FAMILY = {label: product for product, label in FIREWALL_PRODUCTS.items()}

# These revisions have a closed ASA/FTD routing scope. That is not an
# applicability review: in-family findings still use the existing matcher.
_REVIEWED_ASA_FTD_ROUTING_ONLY = frozenset({
    ("cisco-sa-asaftd-vpn-rce-r4rHZ4QV",
     "db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16"),
    ("cisco-sa-asaftd-authbypass-h79qD82x",
     "a90569b3a90519b684955fdc2ccc7a255b43f6861ae8f84760b5140a850dabcf"),
    # Cisco 1.1 export has no fixed statuses; use it for routing only.
})


# Cisco's vulnerable-product sections for these exact exports cover IOS,
# IOS XE (sometimes only access points or controllers), never ASA or FTD.
# Routing to a family is not evidence that an arbitrary model is affected.
_REVIEWED_NON_FIREWALL_SCOPE = {
    ("cisco-sa-ap-secureboot-bypass-zT5vJkSD",
     "e0dd1e1d47137d2fa22e8dbba4650aacf2b8d7c46f74dc843246052e02c83f45"): ("ios_xe",),
    ("cisco-sa-asr903-rsp3-arp-dos-WmfzdvJZ",
     "0051019f6d4f152d02503de7e2e7c55fddd5b6a8057b90580d3418825e3544ea"): ("ios_xe",),
    ("cisco-sa-c2960-3560-sboot-ZtqADrHq",
     "863bb3d76999ed546a39eb99a295dc62dd93fb59eb4a30c7dd0e3f69e5d3ec2d"): ("ios",),
    ("cisco-sa-ewlc-cdp-dos-fpeks9K",
     "202b5b7e9cb763100658400a052397c1bf0ab1d721606249e0e02340170a9e57"): ("ios_xe",),
    ("cisco-sa-wlc-file-uplpd-rHZG9UfC",
     "2d2243f7a97017adacd8ff6c3818d3c2d7f32a585673c33075fe85e85f67813c"): ("ios_xe",),
}


# Reviewed exports mentioning Meraki solely in an explicit negative scope note.
_FTD_NEGATIVE_MERAKI = frozenset({
    ("cisco-sa-ftd-dos-SvKhtjgt",
     "a1cd24bebd7fbcf96467d113d2876b205641ffcdd1f6d30bdab4fb99c137fc0d"),
    ("cisco-sa-ftd-snort-bypass-rLggKzVF",
     "530fd15635402c425094844a67c8dac281a402b64c828274fd43df062d9fbe2f"),
    ("cisco-sa-ftd-snort3ssl-FBEKYXpH",
     "e646413b82517a56803e3ba81e3f53f1d77da6d6aa47c1613ab8140fe1852f5e"),
    ("cisco-sa-ftd2100-snort-dos-M9HuMt75",
     "decfa16798055b189b72aaeec9f83fe3923deb145bb270c3040ccec76c5e0bd0"),
})


def _closed_status_registry(entries: object, products: dict[str, str]) -> bool:
    if not isinstance(entries, list) or not entries or len(entries) > 10_000:
        return False
    for entry in entries:
        status = entry.get("product_status") if isinstance(entry, dict) else None
        if not isinstance(status, dict) or not status:
            return False
        if any(not isinstance(ids, list) or any(not isinstance(pid, str) or pid not in products
                                               for pid in ids) for ids in status.values()):
            return False
        if not any(status.values()):
            return False
    return True


def _only_negative_meraki_note(
    doc: dict[str, Any], header: dict[str, Any], notes: list[dict[str, Any]],
) -> bool:
    """Validate the single allowed mention without interpreting arbitrary prose."""
    if len(notes) <= 2:
        return False
    note = notes[2]
    text = note.get("text")
    if (note.get("title") != "Products Confirmed Not Vulnerable"
        or note.get("category") != "general"
        or not isinstance(text, str)):
        return False
    before, meraki, _ = " ".join(text.casefold().split()).partition("meraki")
    if not meraki or "does not affect the following products:" not in before:
        return False
    # Inspect the decoded document, including keys, after removing only the
    # explicitly allowed text field. Product trees and other notes stay checked.
    clean_notes = [*notes[:2], {**note, "text": ""}, *notes[3:]]
    clean = {**doc, "document": {**header, "notes": clean_notes}}
    return "meraki" not in json.dumps(clean, ensure_ascii=False).casefold()


def _ftd_only_branch(tree: dict[str, Any]) -> bool:
    roots = tree.get("branches")
    if not isinstance(roots, list) or len(roots) != 1 or not isinstance(roots[0], dict):
        return False
    root = roots[0]
    branches = root.get("branches")
    return (root.get("category") == "vendor" and root.get("name") == "Cisco"
            and isinstance(branches, list) and bool(branches)
            and all(isinstance(branch, dict) and (
                branch.get("category") == "product_name"
                or (branch.get("category") == "product_family"
                    and branch.get("name") == FIREWALL_PRODUCTS["ftd"])
            ) for branch in branches))


def _closed_branch_products(branches: object, *, mixed: bool = False) -> dict[str, str] | None:
    """Collect unique leaf IDs from the reviewed Cisco branch grammar."""
    products: dict[str, str] = {}
    visited = 0

    def walk(node: object, depth: int, family: str | None = None) -> bool:
        nonlocal visited
        visited += 1
        if (not isinstance(node, dict) or visited > 10_000 or depth >= len(_CATEGORIES)
            or set(node) - {"category", "name", "branches", "product"}
            or not isinstance(name := node.get("name"), str) or not name):
            return False
        category = node.get("category")
        hardware = mixed and depth == 1 and category == "product_name"
        if not hardware and category != _CATEGORIES[depth]:
            return False
        if depth == 0 and name != "Cisco":
            return False
        if depth == 1:
            family = "hardware" if hardware else _FAMILY.get(name)
            if family is None and mixed:
                family = _FIREWALL_FAMILY.get(name)
            if family is None:
                return False
        if depth < 3 and not hardware:
            children = node.get("branches")
            if ("product" in node or not isinstance(children, list) or not children):
                return False
            return all(walk(child, depth + 1, family) for child in children)
        product = node.get("product")
        if (node.get("branches", []) != [] or not isinstance(product, dict) or family is None
            or product.get("name") != name
            or not isinstance(pid := product.get("product_id"), str) or not pid or pid in products):
            return False
        products[pid] = family
        return True

    if not isinstance(branches, list) or not branches or not all(walk(x, 0) for x in branches):
        return None
    return products


def _mixed_status_products(
    tree: dict[str, Any], relations: dict[str, InstalledOn],
) -> dict[str, str] | None:
    leaves = _closed_branch_products(tree.get("branches"), mixed=True)
    if not leaves or set(leaves).intersection(relations):
        return None
    firewall_leaves = {pid for pid, family in leaves.items() if family in FIREWALL_PRODUCTS}
    hardware = {pid for pid, family in leaves.items() if family == "hardware"}
    if ({rel.software_id for rel in relations.values()} != firewall_leaves
        or {rel.hardware_id for rel in relations.values()} != hardware):
        return None
    ios = {pid: family for pid, family in leaves.items() if family in _FAMILY.values()}
    if not ios:
        return None
    return {**ios, **{pid: _FIREWALL_FAMILY[rel.family] for pid, rel in relations.items()}}


def derive_cisco_scope(advisory_id: str, raw: bytes) -> list[str] | None:
    """Index only closed or explicitly reviewed Cisco advisory product scopes."""
    try:
        if len(raw) > MAX_DOCUMENT_BYTES:
            return None
        doc = _json(raw, MAX_DOCUMENT_BYTES)
        if not isinstance(doc, dict):
            return None
        header = doc.get("document")
        tracking = header.get("tracking") if isinstance(header, dict) else None
        if not isinstance(tracking, dict) or tracking.get("id") != advisory_id:
            return None
        if (not isinstance(header, dict) or header.get("csaf_version") != "2.0"
            or tracking.get("status") not in PUBLISHED_CSAF_STATES):
            return None
        review_key = (advisory_id, hashlib.sha256(raw).hexdigest())
        if ise_only(doc) or reviewed_ise(*review_key):
            return ["ise"]
        if review_key in REVIEWED_AIREOS_SCOPES:
            return list(REVIEWED_AIREOS_SCOPES[review_key])
        # Exact reviewed MX/Z docs share a single firmware leaf, not a hardware family.
        tree = doc.get("product_tree")
        if tree == REVIEWED_MX_TREE:
            review = REVIEWED_MX_REVISIONS.get((advisory_id, hashlib.sha256(raw).hexdigest()))
            status_ids = {MX_PRODUCT_ID: "meraki_mx"}
            if review is None or not _closed_status_registry(doc.get("vulnerabilities"), status_ids):
                return None
            return [
                product for product, models in (("meraki_mx", MX_MODELS), ("meraki_z", Z_MODELS))
                if review.reviewed_models is None or review.reviewed_models & models
            ] or None
        # The reviewed Meraki hardening export relies on vendor notes for MS and Z.
        # Keep IOS XE as a candidate because Cisco lists affected MS releases
        # running it. Scope is not a verdict for every device in those families.
        review_key = (advisory_id, hashlib.sha256(raw).hexdigest())
        if reviewed := _REVIEWED_NON_FIREWALL_SCOPE.get(review_key):
            return list(reviewed)
        if reviewed_ms_scope(doc, *review_key) == "hardening":
            return ["ios_xe", "meraki_mr", "meraki_ms", "meraki_mx", "meraki_z"]
        # Other Meraki documents can use additional product-specific prose.
        notes = header.get("notes", [])
        if not isinstance(notes, list) or any(not isinstance(note, dict) for note in notes):
            return None
        mentions_meraki = b"meraki" in raw.lower() or any(
            "meraki" in str(note.get(key, "")).casefold()
            for note in notes for key in ("title", "text")
        )
        if mentions_meraki and (
            review_key not in _FTD_NEGATIVE_MERAKI or not _only_negative_meraki_note(doc, header, notes)
        ):
            return None
        if (not isinstance(tree, dict) or set(tree) - {"branches", "full_product_names", "relationships"}
            or tree.get("full_product_names", []) != []):
            return None
        relation_nodes = tree.get("relationships", [])
        if relation_nodes != []:
            routing_only = review_key in (_REVIEWED_ASA_FTD_ROUTING_ONLY | REVIEWED_CLOSED_ASA_POSITIVES)
            if (not isinstance(relation_nodes, list)
                or (review_key not in REVIEWED_FIREWALL_REVISIONS and not routing_only)):
                return None
            resolved = firewall_relationships(tree)
            if not resolved or len(resolved) != len(relation_nodes):
                return None
            if review_key in _MIXED_FIREWALL_IOS:
                if mentions_meraki:
                    return None
                status_products = _mixed_status_products(tree, resolved)
            else:
                status_products = {pid: _FIREWALL_FAMILY[rel.family] for pid, rel in resolved.items()}
            if (not status_products
                or not _closed_status_registry(doc.get("vulnerabilities"), status_products)):
                return None
            scope = sorted(set(status_products.values()))
            if routing_only and (mentions_meraki or scope != ["asa", "ftd"]):
                return None
            if mentions_meraki and (scope != ["ftd"] or not _ftd_only_branch(tree)):
                return None
            return scope
        if mentions_meraki:
            return None
        products = _closed_branch_products(tree.get("branches"))
        if products is None:
            return None
        # Keep all declared families, including fixed-only software.
        if not _closed_status_registry(doc.get("vulnerabilities"), products):
            return None
        return sorted(set(products.values()))
    except (ValueError, RecursionError, TypeError):
        return None
