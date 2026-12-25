"""Conservative, offline Cisco CSAF applicability evaluation."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from fortiwatch.advisory_metadata import advisory_severity
from fortiwatch.cisco_aireos import SISF_REVISION, evaluate_aireos
from fortiwatch.cisco_branch_fixes import BranchFixes, branch_fixes, first_fixed_reference
from fortiwatch.cisco_discovery import IOS_FAMILY, IOS_XE_FAMILY
from fortiwatch.cisco_firewall import (
    ASA_SSLVPN_AUTHBYPASS_REVISION,
    FIREWALL_PRODUCTS,
    REVIEWED_ASA_POSITIVES,
    REVIEWED_FIREWALL_REVISIONS,
    asa_5500x_final_train,
    asa_5500x_platform_matches,
    asa_train_within,
    canonical_firewall_release,
    firewall_hardware,
    firewall_relationships,
)
from fortiwatch.cisco_ios import (
    CATALYST_PORT_ADVISORY,
    RESTRICTED_IOS_ADVISORY_IDS,
    REVIEWED_IOS_MODEL_SCOPES,
    REVIEWED_IOS_REVISIONS,
    REVIEWED_IOS_XE_EXCLUDED_MODELS,
    REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS,
    ios_release,
)
from fortiwatch.cisco_ise import evaluate_ise
from fortiwatch.cisco_source import MAX_DOCUMENT_BYTES, PUBLISHED_CSAF_STATES, _json
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX, meets_fix_floor
from fortiwatch.matching import Applicability, AssetSoftware
from fortiwatch.meraki_matching import MERAKI_PRODUCTS, evaluate_meraki_mx
from fortiwatch.meraki_mr import evaluate_meraki_mr
from fortiwatch.meraki_ms import (
    MS_FAMILY,
    MS_LEGACY_CVE,
    MS_LEGACY_POINTERS,
    MSReview,
    evaluate_meraki_ms,
    reviewed_ms_scope,
)
from fortiwatch.severity import SEVERITIES
from fortiwatch.software_identity import inventory_product

FIREWALL_SOURCE_REVIEW = "Cisco Secure Firewall advisory revision requires review"
IOS_SOURCE_REVIEW = "Cisco IOS advisory revision requires review"
CISCO_REVISION_REVIEW_REASONS = (FIREWALL_SOURCE_REVIEW, IOS_SOURCE_REVIEW)
CISCO_IOS_XE_MATCHER_REVISION = "ios-xe-service-pack-v10"
IOS_XE_VERSION = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)([a-z][0-9]*)?")
REVIEWED_IOS_XE_IMAGES = {
    ("ASR1001-X", "asr1001x-universalk9.16.06.04.SPA.bin"): "16.6.4",
}
CISCO_AFFECTED_POINTER = re.compile(r"/vulnerabilities/(\d+)/product_status/known_affected(?:/(\d+))?")

# This advisory publishes ASA software leaves instead of installed-on
# relationships. Its published fixed table is an independent positive guard.
REVIEWED_ASA_HARDENING = (
    "cisco-sa-hardening-asaftdfmc-uvpPROhN",
    "76649abc01566007b9f2fa0f9127e1deb8dc47c3b2aa954b327f3ec47c8752bd",
)
_ASA_HARDENING_MODELS = {
    "ASA 5506-X": (9, 16), "ASA 5508-X": (9, 16), "ASA 5516-X": (9, 16),
    "FPR1010": None, "FPR-1010": None, "FPR1140": None, "FPR-1140": None,
    "FPR1140-ASA-K9": None, "FPR-4110": None, "FPR-4110-K9": None,
    "ASAV50": None, "CISCO ASAV50": None,
}

# Checksum-verified, exact revision of CVE-2026-131524. The source only
# enumerates known-affected pairs; absent evidence cannot clear a device.
_CISCO_ASAFTD_VPN_RCE_REVISION = (
    "cisco-sa-asaftd-vpn-rce-r4rHZ4QV",
    "db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16",
)
# These names identify the same Cisco hardware or ASAv entitlement family,
# not the currently installed release or the VPN exposure/configuration.
_ASAFTD_VPN_RCE_ASA_ALIASES = {
    "FPR1010": "FPR-1010",
    "FPR1140-ASA-K9": "FPR-1140",
    "FPR-4110-K9": "FPR-4110",
    "ASAV10": "ASAV",
    "ASAV30": "ASAV",
    "ASAV50": "ASAV",
    "CISCO ASAV50": "ASAV",
}



def reviewed_cisco_asaftd_revision(advisory_id: str, digest: str) -> bool:
    return (advisory_id, digest) == _CISCO_ASAFTD_VPN_RCE_REVISION


def reviewed_firewall_model(product: str, model: str, advisory: str, revision: str) -> str:
    if product == "asa" and reviewed_cisco_asaftd_revision(advisory, revision):
        return _ASAFTD_VPN_RCE_ASA_ALIASES.get(model.upper(), model)
    return model


@dataclass(frozen=True)
class CiscoMetadata:
    title: str | None
    cves: dict[int, str]
    summary: str | None
    entries: list[dict[str, object]]
    product_tree: object
    advisory: str
    revision: str
    branch_fixes: BranchFixes
    first_fixed_reference: str | None
    release_at: datetime | None
    ms_scope: MSReview | None = None


def cisco_finding_metadata(raw: bytes, expected_id: str) -> CiscoMetadata:
    """Extract bounded display metadata indexed by the original vulnerability position."""
    document = _json(raw, MAX_DOCUMENT_BYTES)
    if not isinstance(document, dict) or not isinstance(header := document.get("document"), dict):
        raise ValueError("invalid Cisco advisory metadata")
    tracking = header.get("tracking")
    if (not isinstance(tracking, dict) or tracking.get("id") != expected_id
        or header.get("csaf_version") != "2.0" or tracking.get("status") not in PUBLISHED_CSAF_STATES):
        raise ValueError("Cisco advisory identity mismatch")
    title = header.get("title")
    vulnerabilities = document.get("vulnerabilities")
    entries = [entry if isinstance(entry, dict) else {} for entry in vulnerabilities
               ] if isinstance(vulnerabilities, list) else []
    cves = {index: cve for index, entry in enumerate(entries)
            if isinstance(cve := entry.get("cve"), str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve)}
    notes = header.get("notes")
    summaries = [note.get("text") for note in notes
                 if isinstance(note, dict) and note.get("category") == "summary"
                 ] if isinstance(notes, list) else []
    summary = summaries[0] if len(summaries) == 1 else None
    fixed = [
        note.get("text") for note in notes
        if isinstance(note, dict) and note.get("category") == "general"
        and note.get("title") == "Fixed Software"
    ] if isinstance(notes, list) else []
    note = fixed[0] if len(fixed) == 1 else None
    fixed_software = note if isinstance(note, str) and len(note) <= 25_000 else ""
    reference = first_fixed_reference(fixed_software, header.get("references"), expected_id)
    release_at = None
    timestamp = tracking.get("current_release_date")
    if tracking.get("status") == "final" and isinstance(timestamp, str) and "T" in timestamp:
        try:
            instant = datetime.fromisoformat(timestamp)
            release_at = instant if instant.utcoffset() is not None else None
        except ValueError:
            pass
    revision = hashlib.sha256(raw).hexdigest()
    return CiscoMetadata(
        title if isinstance(title, str) and 0 < len(title) <= 300 else None, cves,
        summary.strip() if isinstance(summary, str) and 0 < len(summary) <= 4000 else None,
        entries, document.get("product_tree"), expected_id, revision, branch_fixes(fixed_software),
        reference, release_at,
        reviewed_ms_scope(document, expected_id, revision),
    )


def cisco_catalog_metadata(
    metadata: CiscoMetadata, *, limit: int | None = 30,
) -> tuple[list[str], str | None]:
    """Resolve display families and severity from reviewed source evidence."""
    products, severity, _ = cisco_catalog_ratings(metadata, limit=limit)
    return products, severity


def cisco_catalog_ratings(
    metadata: CiscoMetadata, *, limit: int | None = 30,
) -> tuple[list[str], str | None, float | None]:
    """Return one advisory score only when it covers the sole CVE and all affected IDs."""
    tree = metadata.product_tree
    if not isinstance(tree, dict):
        return [], None, None
    branches = tree.get("branches")
    nodes: list[tuple[object, str | None]] = (
        [(node, None) for node in branches] if isinstance(branches, list) else []
    )
    full_products = tree.get("full_product_names")
    if isinstance(full_products, list):
        nodes.extend(({"product": product}, None) for product in full_products)
    names: dict[str, str | None] = {}
    seen = 0
    while nodes and seen < 10_000:
        node, family = nodes.pop()
        seen += 1
        if not isinstance(node, dict):
            continue
        label = node.get("name")
        if node.get("category") == "product_family" and isinstance(label, str) and 0 < len(label) <= 120:
            family = label
        product = node.get("product")
        if isinstance(product, dict) and isinstance(product_id := product.get("product_id"), str):
            name = family or product.get("name")
            names[product_id] = (
                name if product_id not in names and isinstance(name, str) and 0 < len(name) <= 120 else None
            )
        children = node.get("branches")
        if isinstance(children, list):
            nodes.extend((child, family) for child in children)
    if nodes:
        return [], None, None
    for product_id, relationship in firewall_relationships(tree).items():
        names[product_id] = relationship.family

    products: set[str] = {MS_FAMILY} if metadata.ms_scope is not None else set()
    scored_entries: list[dict[str, object]] = []
    scores_by_product: dict[str, set[tuple[str, float]]] = {}
    complete = len(metadata.entries) == 1 and set(metadata.cves) == {0}
    for entry in metadata.entries:
        status = entry.get("product_status")
        known_affected = status.get("known_affected") if isinstance(status, dict) else None
        if not isinstance(known_affected, list):
            continue
        affected_ids = {pid for pid in known_affected if isinstance(pid, str) and names.get(pid) is not None}
        products.update(name for pid in affected_ids if (name := names[pid]) is not None)
        complete = complete and bool(affected_ids) and len(affected_ids) == len(set(
            pid for pid in known_affected if isinstance(pid, str)
        )) and all(isinstance(pid, str) for pid in known_affected)
        scores = entry.get("scores")
        if isinstance(scores, list):
            scored_entries.append({"scores": [
                score for score in scores if isinstance(score, dict)
                and isinstance(score.get("products"), list)
                and any(isinstance(pid, str) and pid in affected_ids for pid in score["products"])
            ]})
        if complete and isinstance(scores, list):
            scores_by_product = {pid: set() for pid in affected_ids}
            for score in scores:
                if not isinstance(score, dict) or not isinstance(ids := score.get("products"), list):
                    continue
                relevant = affected_ids.intersection(pid for pid in ids if isinstance(pid, str))
                metric = score.get("cvss_v3")
                if not relevant or not isinstance(metric, dict) or metric.get("version") != "3.1":
                    continue
                value, label = metric.get("baseScore"), metric.get("baseSeverity")
                if (isinstance(value, bool) or not isinstance(value, (int, float))
                        or not 0 <= value <= 10 or round(value, 1) != value
                        or not isinstance(label, str) or label not in SEVERITIES):
                    complete = False
                    break
                for pid in relevant:
                    scores_by_product[pid].add((label, float(value)))
    severity = advisory_severity(scored_entries)
    values = {value for ratings in scores_by_product.values() for value in ratings}
    score = None
    if complete and scores_by_product and all(scores_by_product.values()) and len(values) == 1:
        label, value = next(iter(values))
        if label == severity:
            score = value
    return sorted(products)[:limit], severity, score


def cisco_affected_version_groups(
    metadata: CiscoMetadata,
) -> list[dict[str, str | list[str]]]:
    """Project exact CSAF known_affected releases, without reconstructing version ranges."""
    tree = metadata.product_tree
    if not isinstance(tree, dict):
        return []
    branches = tree.get("branches", [])
    full_names = tree.get("full_product_names", [])
    relations = tree.get("relationships", [])
    if not all(isinstance(items, list) and len(items) <= 10_000
               for items in (branches, full_names, relations)):
        return []

    counts: Counter[str] = Counter()
    releases: dict[str, tuple[str, str, str]] = {}
    nodes: list[tuple[Any, tuple[tuple[str, str], ...]]] = [(node, ()) for node in branches]
    visited = 0
    while nodes:
        node, ancestors = nodes.pop()
        visited += 1
        if visited > 10_000 or len(ancestors) > 8 or not isinstance(node, dict):
            return []
        category, name = node.get("category"), node.get("name")
        children = node.get("branches", [])
        if not isinstance(category, str) or not isinstance(name, str) or not isinstance(children, list):
            return []
        path = (*ancestors, (category, name))
        nodes.extend((child, path) for child in children)
        product = node.get("product")
        if product is None:
            continue
        if not isinstance(product, dict) or not isinstance(pid := product.get("product_id"), str) or not pid:
            return []
        counts[pid] += 1
        if (children or len(path) != 4 or path[0] != ("vendor", "Cisco")
            or path[1][0] != "product_family" or path[2][0] != "product_version"
            or category != "service_pack" or product.get("name") != name):
            continue
        family, train = path[1][1], path[2][1]
        if len(name) <= 48 and (
            (family == IOS_FAMILY and ios_release(name) == (train, name))
            or (family == IOS_XE_FAMILY and IOS_XE_VERSION.fullmatch(name) is not None
                and train == name.rsplit(".", 1)[0])
        ):
            releases[pid] = (family, "", name)

    endpoints: dict[str, tuple[str, str]] = {}
    for product in full_names + [
        relation.get("full_product_name") if isinstance(relation, dict) else None for relation in relations
    ]:
        if not isinstance(product, dict) or not isinstance(pid := product.get("product_id"), str) or not pid:
            return []
        counts[pid] += 1
    for pid, relation in firewall_relationships(tree).items():
        product_key = next((key for key, family in FIREWALL_PRODUCTS.items()
                            if family == relation.family), None)
        if (product_key and len(relation.version) <= 48
            and canonical_firewall_release(product_key, relation.version) == relation.version
            and 0 < len(relation.hardware) <= 120):
            releases[pid] = (relation.family, relation.hardware, relation.version)
            endpoints[pid] = (relation.software_id, relation.hardware_id)

    groups: dict[tuple[str, str], set[str]] = {}
    for entry in metadata.entries:
        statuses = entry.get("product_status")
        if not isinstance(statuses, dict):
            continue
        positive = statuses.get("known_affected")
        if not isinstance(positive, list):
            continue
        other_statuses = [ids for label, ids in statuses.items() if label != "known_affected"]
        if any(not isinstance(ids, list) for ids in other_statuses):
            continue
        other_ids = {pid for ids in other_statuses for pid in ids if isinstance(pid, str)}
        for pid in positive:
            if (not isinstance(pid, str) or counts[pid] != 1 or pid not in releases
                or pid in other_ids or any(endpoint in other_ids for endpoint in endpoints.get(pid, ()))):
                continue
            family, hardware, version = releases[pid]
            groups.setdefault((family, hardware), set()).add(version)

    def release_order(version: str) -> tuple[tuple[int, int, str], ...]:
        return tuple((0, int(part), "") if part.isdecimal() else (1, 0, part.casefold())
                     for part in re.split(r"([0-9]+)", version))

    result: list[dict[str, str | list[str]]] = []
    for (family, hardware), versions in sorted(groups.items()):
        group: dict[str, str | list[str]] = {
            "product": family, "versions": sorted(versions, key=release_order),
        }
        if hardware:
            group["platform"] = hardware
        result.append(group)
    return result


def cisco_matched_cve_indices(
    metadata: CiscoMetadata, product: str, evidence_pointers: list[str],
) -> set[int]:
    """Resolve prose-based CVE attribution separately from structured product IDs."""
    return cisco_evidence_indices(metadata.cves, metadata.ms_scope == "legacy", product, evidence_pointers)


def cisco_evidence_indices(
    cves: dict[int, str], legacy_ms: bool, product: str, evidence_pointers: list[str],
) -> set[int]:
    if product == "meraki_ms":
        return ({0} if legacy_ms
                and cves == {0: MS_LEGACY_CVE}
                and tuple(evidence_pointers) == MS_LEGACY_POINTERS else set())
    return {int(match[1]) for pointer in evidence_pointers
            if (match := CISCO_AFFECTED_POINTER.fullmatch(pointer))}


def cisco_matched_cvss(
    entries: list[dict[str, object]], cves: dict[int, str], evidence_pointers: list[str],
) -> list[dict[str, str | None]]:
    """Return a score only for the exact affected product pointed to by the evaluation."""
    result: list[dict[str, str | None]] = []
    for pointer in dict.fromkeys(evidence_pointers):
        match = CISCO_AFFECTED_POINTER.fullmatch(pointer)
        if not match or match[2] is None:
            continue
        index, item_index = int(match[1]), int(match[2])
        if index >= len(entries):
            continue
        entry = entries[index]
        status = entry.get("product_status")
        ids = status.get("known_affected") if isinstance(status, dict) else None
        scores = entry.get("scores")
        if (not isinstance(ids, list) or item_index >= len(ids) or not isinstance(scores, list)
            or not isinstance(product_id := ids[item_index], str) or not product_id):
            continue
        labels: dict[str, int] = {}
        for score_index, score in enumerate(scores):
            if not isinstance(score, dict):
                continue
            products, cvss = score.get("products"), score.get("cvss_v3")
            if (isinstance(products, list) and product_id in products and isinstance(cvss, dict)
                and cvss.get("version") == "3.1"
                and isinstance(severity := cvss.get("baseSeverity"), str) and severity in SEVERITIES):
                labels.setdefault(severity, score_index)
        if len(labels) == 1:
            severity, score_index = next(iter(labels.items()))
            result.append({
                "cve": cves.get(index), "severity": severity, "cvss_version": "3.1",
                "source_pointer": f"/vulnerabilities/{index}/scores/{score_index}",
            })
    return result


def ios_xe_release(version: str, model: str | None) -> str | None:
    raw_version = REVIEWED_IOS_XE_IMAGES.get((model or "", version), version)
    match = IOS_XE_VERSION.fullmatch(raw_version)
    if not match:
        return None
    components = ".".join(part.lstrip("0") or "0" for part in match.group(1, 2, 3))
    return components + (match[4] or "")


def _status_pointers(
    vulnerabilities: list[Any], product_id: str, endpoints: tuple[str, ...] = (),
) -> tuple[list[str], list[str]]:
    affected: list[str] = []
    contradictions: list[str] = []
    for index, vulnerability in enumerate(vulnerabilities):
        if not isinstance(vulnerability, dict):
            raise ValueError("invalid Cisco vulnerability entry")
        status = vulnerability.get("product_status")
        if not isinstance(status, dict):
            raise ValueError("unparsed Cisco product status")
        for label, ids in status.items():
            if not isinstance(ids, list) or any(not isinstance(item, str) for item in ids):
                raise ValueError("unparsed Cisco product status")
            for item_index, candidate in enumerate(ids):
                if candidate == product_id and label == "known_affected":
                    affected.append(f"/vulnerabilities/{index}/product_status/{label}/{item_index}")
                elif label != "known_affected" and (candidate == product_id or candidate in endpoints):
                    contradictions.append(f"/vulnerabilities/{index}/product_status/{label}/{item_index}")
    return affected, contradictions


def _ordered_cisco_release(product: str, version: str) -> tuple[int, ...] | None:
    if product == "ios":
        match = re.fullmatch(r"(\d+)\.(\d+)\((\d+)\)[A-Z]+(\d*)", version)
        return tuple(int(part or "0") for part in match.groups()) if match else None
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", version) or len(version) > 48:
        return None
    parts = tuple(map(int, version.split(".")))
    return parts + (0,) if len(parts) == 3 else parts


def _cisco_fixed_result(
    vulnerabilities: list[Any], releases: dict[str, tuple[str, str]], *,
    product: str, installed: str, advisory_id: str, digest: str,
) -> Applicability | None:
    """Require explicit fixed evidence for every CSAF entry in the exact train/scope."""
    current = _ordered_cisco_release(product, installed)
    if current is None or not releases or not 1 <= len(vulnerabilities) <= 100:
        return None
    proof: list[tuple[tuple[int, ...], str, str, str]] = []
    for index, vulnerability in enumerate(vulnerabilities):
        status = vulnerability.get("product_status") if isinstance(vulnerability, dict) else None
        if not isinstance(status, dict):
            return None
        floors: list[tuple[tuple[int, ...], str, str, str]] = []
        affected: list[tuple[int, ...]] = []
        relevant = False
        for category, ids in status.items():
            if not isinstance(ids, list) or not all(isinstance(pid, str) for pid in ids):
                return None
            for number, pid in enumerate(ids):
                if pid not in releases:
                    continue
                relevant = True
                name, product_pointer = releases[pid]
                version = _ordered_cisco_release(product, name)
                if version is None:
                    return None
                if category in {"first_fixed", "fixed"}:
                    floors.append((version, name, product_pointer,
                                   f"/vulnerabilities/{index}/product_status/{category}/{number}"))
                elif category in {"known_affected", "first_affected", "last_affected"}:
                    affected.append(version)
                elif category != "known_not_affected":
                    return None
        if not relevant:
            continue
        if not floors or len({floor[0] for floor in floors}) != 1:
            return None
        floor = floors[0]
        if (not meets_fix_floor(current, floor[0])
            or any(version >= floor[0] for version in affected)):
            return None
        proof.append(floor)
    if not proof:
        return None
    _, minimum, _, _ = max(proof)
    pointers = tuple(dict.fromkeys(pointer for item in proof for pointer in item[2:]))
    return Applicability(
        "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, pointers, VERIFIED_RELEASE_FIX, minimum,
    )


def _verified_firewall_branch_floor(
    source: CiscoMetadata, reference: CiscoMetadata | None, product: str,
    hardware: str, installed_release: str, advisory_id: str, digest: str,
) -> Applicability | None:
    """Apply a published fixed floor only to a confirmed platform and release train."""
    if product != "asa" or not 1 <= len(source.entries) <= 100:
        return None
    installed = _ordered_cisco_release(product, installed_release)
    if installed is None:
        return None
    branch = product, ".".join(installed_release.split(".")[:2])
    tables = [source.branch_fixes]
    if (reference and source.first_fixed_reference == reference.advisory and source.release_at
            and reference.release_at and reference.release_at <= source.release_at):
        tables.append(reference.branch_fixes)
    supplied = [table[branch] for table in tables if branch in table]
    rule = supplied[0] if supplied else None
    if rule is None or any(other != rule for other in supplied):
        return None
    floor = _ordered_cisco_release(product, rule.version)
    if floor is None or installed[:2] != floor[:2] or installed < floor:
        return None
    exceptions = {_ordered_cisco_release(product, item) for item in rule.affected_hotfixes}
    if installed in exceptions:
        return None
    links = firewall_relationships(source.product_tree)
    versions = {
        pid: (parsed, relation.pointer)
        for pid, relation in links.items()
        if relation.family == FIREWALL_PRODUCTS[product] and relation.hardware == hardware
        and (parsed := _ordered_cisco_release(product, relation.version)) is not None
        and parsed[:2] == installed[:2]
    }
    proof: list[str] = []
    for index, entry in enumerate(source.entries):
        statuses = entry.get("product_status")
        if not isinstance(statuses, dict) or not all(
            isinstance(items, list) and all(isinstance(item, str) for item in items)
            for items in statuses.values()
        ):
            return None
        scoped = [(kind, offset, *versions[pid])
                  for kind, ids in statuses.items() for offset, pid in enumerate(ids) if pid in versions]
        # Never clear a version on contrary or uncertain platform evidence.
        if any((kind in {"known_affected", "first_affected", "last_affected"}
                and version >= floor and (version == installed or version not in exceptions))
               or kind not in {"known_affected", "first_affected", "last_affected",
                               "known_not_affected", "first_fixed", "fixed", "recommended"}
               for kind, _, version, _ in scoped):
            return None
        if not (prior := next((
            (pointer, f"/vulnerabilities/{index}/product_status/{kind}/{offset}")
            for kind, offset, version, pointer in scoped
            if kind == "known_affected" and version < floor
        ), None)):
            return None
        proof.extend(prior)
    return Applicability(
        "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, tuple(dict.fromkeys(proof)),
        VERIFIED_RELEASE_FIX, rule.version,
    )


def _asa_hardening_positive(
    document: dict[str, Any], asset: AssetSoftware, raw: bytes, advisory_id: str, digest: str,
) -> Applicability | None:
    model = (asset.model or "").strip().upper()
    if model not in _ASA_HARDENING_MODELS:
        return None
    release = canonical_firewall_release("asa", asset.version)
    installed = _ordered_cisco_release("asa", release) if release is not None else None
    if installed is None or release is None or installed[:2] not in {(9, 16), (9, 18), (9, 20)}:
        return None
    limit = _ASA_HARDENING_MODELS[model]
    if limit is not None and installed[:2] > limit:
        return None
    metadata = cisco_finding_metadata(raw, advisory_id)
    rule = metadata.branch_fixes.get(("asa", ".".join(release.split(".")[:2])))
    floor = _ordered_cisco_release("asa", rule.version) if rule else None
    if rule is None or floor is None or (installed >= floor and release not in rule.affected_hotfixes):
        return None
    tree = document["product_tree"]
    if tree.get("relationships") or tree.get("full_product_names"):
        return None
    leaves = [
        (leaf["product"]["product_id"], f"/product_tree/branches/{i}/branches/{j}/branches/{k}/branches/{m}")
        for i, root in enumerate(tree["branches"])
        if (root["category"], root["name"]) == ("vendor", "Cisco")
        for j, family in enumerate(root["branches"])
        if (family["category"], family["name"]) == ("product_family", FIREWALL_PRODUCTS["asa"])
        for k, branch in enumerate(family["branches"])
        if (branch["category"], branch["name"]) == ("product_version", ".".join(release.split(".")[:2]))
        for m, leaf in enumerate(branch["branches"])
        if (leaf["category"], leaf["name"], leaf["product"]["name"]) == ("service_pack", release, release)
    ]
    if not leaves and release in rule.affected_hotfixes:
        # The table explicitly names this build, but does not attribute each CVE.
        return Applicability(
            "AFFECTED", "UNKNOWN", advisory_id, digest, ("/document/notes/5/text",),
            "Cisco explicitly lists this ASA hotfix as affected",
        )
    if len(leaves) != 1:
        return None
    (pid, pointer), = leaves
    affected, conflict = _status_pointers(document["vulnerabilities"], pid)
    if not affected or conflict:
        return None
    return Applicability(
        "AFFECTED", "UNKNOWN", advisory_id, digest,
        (pointer, "/document/notes/5/text", *affected),
        "Cisco lists this exact ASA release as affected and its published fix table agrees",
    )


def _evaluate_firewall(document: dict[str, Any], asset: AssetSoftware,
                       advisory_id: str, digest: str, *,
                       raw: bytes, reference: CiscoMetadata | None = None) -> Applicability:
    def unknown(reason: str, pointers: tuple[str, ...] = ()) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, pointers, reason)

    if asset.product == "asa" and (advisory_id, digest) == REVIEWED_ASA_HARDENING:
        return (_asa_hardening_positive(document, asset, raw, advisory_id, digest)
                or unknown("Cisco published hardening evidence does not confirm this model and release"))
    is_reviewed_vpn_rce = reviewed_cisco_asaftd_revision(advisory_id, digest)
    asa_positive_only = asset.product == "asa" and (advisory_id, digest) in REVIEWED_ASA_POSITIVES
    if not (is_reviewed_vpn_rce or asa_positive_only or (advisory_id, digest) in REVIEWED_FIREWALL_REVISIONS):
        return unknown(FIREWALL_SOURCE_REVIEW)
    model = asset.model
    if model is not None:
        model = reviewed_firewall_model(asset.product, model, advisory_id, digest)
    hardware = firewall_hardware(asset.product, model)
    if hardware is None:
        return unknown("Cisco Secure Firewall hardware model is missing or unsupported")
    installed_release = canonical_firewall_release(asset.product, asset.version)
    if installed_release is None:
        return unknown("unsupported Cisco Secure Firewall installed version grammar")
    if asset.product == "asa" and (final_train := asa_5500x_final_train(model)) is not None:
        if not asa_5500x_platform_matches(model, asset.platform):
            return unknown("Cisco ASA 5500-X reported model and platform conflict")
        if not asa_train_within(installed_release, final_train):
            return unknown("Cisco ASA release exceeds the model's final supported train")
    if asa_positive_only and (advisory_id, digest) == ASA_SSLVPN_AUTHBYPASS_REVISION:
        # The release table must not be contradicted by the machine export.
        # This is a guard on positive evidence, not a proof of non-applicability.
        installed = _ordered_cisco_release("asa", installed_release)
        by_train: dict[tuple[int, ...], tuple[int, ...]] = {
            (9, 20): (9, 20, 4, 54), (9, 22): (9, 22, 3, 50), (9, 24): (9, 24, 10, 3),
        }
        if installed is None or (
            installed[:2] > (9, 18)
            and installed[:2] != (9, 23)
            and (installed[:2] not in by_train or installed >= by_train[installed[:2]])
        ):
            return unknown("Cisco published release table does not confirm this affected release")
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        return unknown("incomplete Cisco vulnerability list")
    relationships = firewall_relationships(document.get("product_tree"))
    matches = [
        (product_id, relation)
        for product_id, relation in relationships.items()
        if (relation.family, relation.version, relation.hardware) == (
            FIREWALL_PRODUCTS[asset.product], installed_release, hardware,
        )
    ]
    if len(matches) > 1:
        return unknown("no unique Cisco Secure Firewall installed-on relationship")
    if matches:
        product_id, relation = matches[0]
        try:
            affected, contradictions = _status_pointers(vulnerabilities, product_id,
                                                        (relation.software_id, relation.hardware_id))
        except ValueError as exc:
            return unknown(str(exc))
        if affected and contradictions:
            return unknown(
                "conflicting or unsupported Cisco product status", tuple(affected + contradictions)
            )
        if affected:
            return Applicability(
                "AFFECTED",
                "UNKNOWN",
                advisory_id,
                digest,
                (relation.pointer, *affected),
                "exact Cisco Secure Firewall version and hardware relationship is known_affected",
            )
    if asa_positive_only:
        return unknown(FIREWALL_SOURCE_REVIEW)
    if asset.product == "asa":
        source = cisco_finding_metadata(raw, advisory_id)
        if fixed_floor := _verified_firewall_branch_floor(
            source, reference, asset.product, hardware, installed_release, advisory_id, digest,
        ):
            return fixed_floor
    if is_reviewed_vpn_rce:
        return unknown("no explicit affected status for this Cisco Secure Firewall version and model")
    installed = _ordered_cisco_release(asset.product, installed_release)
    relevant = {
        pid: (rel.version, rel.pointer)
        for pid, rel in relationships.items()
        if rel.family == FIREWALL_PRODUCTS[asset.product]
        and rel.hardware == hardware
        and installed is not None
        and (v := _ordered_cisco_release(asset.product, rel.version)) is not None
        and installed[:2] == v[:2]
    }
    fixed = _cisco_fixed_result(
        vulnerabilities,
        relevant,
        product=asset.product,
        installed=installed_release,
        advisory_id=advisory_id,
        digest=digest,
    )
    return fixed or unknown(
        "no explicit affected or fixed status for this Cisco Secure Firewall version and model"
    )


def evaluate_cisco(
    raw: bytes, asset: AssetSoftware, *, reference: CiscoMetadata | None = None,
) -> Applicability:
    """Evaluate Cisco software against product-specific CSAF evidence."""
    asset = replace(asset, product=inventory_product("cisco", asset.product))
    document = _json(raw, MAX_DOCUMENT_BYTES)
    if not isinstance(document, dict):
        raise ValueError("invalid Cisco document")
    header = document.get("document")
    tracking = header.get("tracking") if isinstance(header, dict) else None
    if (not isinstance(tracking, dict)
        or not isinstance(advisory_id := tracking.get("id"), str) or not advisory_id):
        raise ValueError("missing Cisco advisory identity")
    digest = hashlib.sha256(raw).hexdigest()

    def unknown(reason: str, pointers: tuple[str, ...] = ()) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, pointers, reason)

    if tracking.get("status") not in PUBLISHED_CSAF_STATES:
        return unknown("Cisco CSAF is not in a published tracking state")
    if asset.platform is not None or asset.edition is not None:
        return unknown("unsupported Cisco product or asset qualifiers")
    if asset.product == "aireos":
        return evaluate_aireos(document, asset, advisory_id, digest)
    if (advisory_id, digest) == SISF_REVISION and asset.product in {"ios", "ios_xe"}:
        return unknown("Verify SISF configuration on this Cisco platform", ("/document/notes/1/text",))
    if asset.product == "ise":
        return evaluate_ise(document, asset.version, advisory_id, digest)
    if asset.product in FIREWALL_PRODUCTS:
        return _evaluate_firewall(document, asset, advisory_id, digest, raw=raw, reference=reference)
    if asset.product == "meraki_mr":
        return evaluate_meraki_mr(document, asset, advisory_id, digest)
    if asset.product == "meraki_ms":
        return evaluate_meraki_ms(document, asset, advisory_id, digest)
    if asset.product in MERAKI_PRODUCTS:
        return evaluate_meraki_mx(document, asset, advisory_id, digest)
    # An IOS XE service_pack leaf identifies the controller release. It
    # cannot establish installation of a separate access point service pack.
    if asset.product == "ios_xe" and isinstance(header, dict) and isinstance(header.get("notes"), list):
        for index, note in enumerate(header["notes"]):
            if (isinstance(note, dict) and note.get("title") == "Fixed Software"
                and isinstance(note.get("text"), str)
                and re.search(r"\b(?:APSPs?|(?:AP|access point) service packs?)\b", note["text"], re.I)):
                return unknown("Verify the access point service pack separately from the controller release",
                               (f"/document/notes/{index}/text",))
    xe_release = ios_xe_release(asset.version, asset.model) if asset.product == "ios_xe" else None
    model_scope = REVIEWED_IOS_MODEL_SCOPES.get((advisory_id, digest))
    scope_pointers: tuple[str, ...] = ()
    # A missing model must not bypass a known hardware restriction, including
    # when Cisco publishes a new, not-yet-reviewed revision of the advisory.
    restricted = advisory_id.casefold() in RESTRICTED_IOS_ADVISORY_IDS or any(
        reviewed_id.casefold() == advisory_id.casefold() for reviewed_id, _ in REVIEWED_IOS_MODEL_SCOPES
    )
    excluded_models = REVIEWED_IOS_XE_EXCLUDED_MODELS.get((advisory_id, digest), frozenset())
    if (asset.product == "ios_xe" and xe_release is not None
            and (asset.model or "").upper() in excluded_models):
        return Applicability("NOT_AFFECTED", "UNKNOWN", advisory_id, digest,
                             ("/document/notes/1/text", "/document/notes/2/text"),
                             "Cisco explicitly excludes this hardware family from the affected products")
    if asset.product in {"ios", "ios_xe"} and restricted:
        release_label = xe_release if asset.product == "ios_xe" else asset.version
        identity = (asset.product, (asset.model or "").upper(), release_label)
        if release_label is None or model_scope is None or identity not in model_scope:
            return unknown("Cisco hardware-restricted advisory requires exact reviewed model and release")
        notes = header.get("notes") if isinstance(header, dict) else None
        if not isinstance(notes, list) or len(notes) < 2:
            return unknown("missing reviewed Cisco hardware scope")
        note = notes[1]
        if (not isinstance(note, dict) or note.get("title") != "Vulnerable Products"
            or not isinstance(note.get("text"), str) or not note["text"]):
            return unknown("missing reviewed Cisco hardware scope")
        scope_pointers = ("/document/notes/1/text",)
        if advisory_id == CATALYST_PORT_ADVISORY:
            return unknown("Verify a trunk, TrustSec or MACsec-enabled port on this Catalyst switch",
                           scope_pointers)
    if asset.product == "ios":
        if model_scope is None and (advisory_id, digest) not in REVIEWED_IOS_REVISIONS:
            return unknown(IOS_SOURCE_REVIEW)
        release = ios_release(asset.version)
        if release is None:
            return unknown("unsupported Cisco IOS installed version grammar")
        branch_version, installed_version = release
        family, label = IOS_FAMILY, "IOS"
    elif asset.product == "ios_xe":
        if (asset.model is not None and model_scope is None
            and (advisory_id, digest) not in REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS):
            return unknown("Cisco model applicability requires source review")
        if xe_release is None:
            return unknown("unsupported Cisco installed version grammar")
        installed_version = xe_release
        branch_version = installed_version.rsplit(".", 1)[0]
        family, label = IOS_XE_FAMILY, "IOS XE"
    else:
        return unknown("unsupported Cisco product or asset qualifiers")

    tree = document.get("product_tree")
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(tree, dict) or not isinstance(vulnerabilities, list):
        return unknown("incomplete Cisco product tree or vulnerability list")
    matches: list[tuple[str, str]] = []
    train_releases: dict[str, tuple[str, str]] = {}
    counts: Counter[str] = Counter()
    unresolved = False
    visited = 0

    def visit(node: dict[str, Any], path: tuple[tuple[str, str], ...], pointer: str) -> None:
        nonlocal unresolved, visited
        visited += 1
        if len(path) > 6 or visited > 10_000:
            unresolved = True
            return
        branches = node.get("branches", [])
        if not isinstance(branches, list):
            unresolved = True
            return
        for index, branch in enumerate(branches):
            if not isinstance(branch, dict):
                unresolved = True
                continue
            category, name = branch.get("category"), branch.get("name")
            if not isinstance(category, str) or not isinstance(name, str):
                unresolved = True
                continue
            visit(branch, (*path, (category, name)), f"{pointer}/branches/{index}")
        product = node.get("product")
        if product is not None:
            if (not isinstance(product, dict) or not isinstance(product_id := product.get("product_id"), str)
                or not product_id):
                unresolved = True
                return
            counts[product_id] += 1
            if (not branches and len(path) == 4 and path[:3] == (
                ("vendor", "Cisco"), ("product_family", family), ("product_version", branch_version),
            ) and path[3][0] == "service_pack" and product.get("name") == path[3][1]):
                release_name = path[3][1]
                identity = (asset.product, (asset.model or "").upper(), release_name)
                if not restricted or model_scope is not None and identity in model_scope:
                    train_releases[product_id] = (release_name, f"{pointer}/product")
                if release_name == installed_version:
                    matches.append((product_id, f"{pointer}/product"))

    visit(tree, (), "/product_tree")
    # CSAF product IDs are globally unique, including relationship products.
    # A duplicate in a different family must not lend its status to this asset.
    full_products = tree.get("full_product_names", [])
    relationships = tree.get("relationships", [])
    if not isinstance(full_products, list) or not isinstance(relationships, list):
        return unknown("incomplete Cisco product identity registry")
    additional = full_products + [
        relation.get("full_product_name") if isinstance(relation, dict) else None
        for relation in relationships
    ]
    for item in additional:
        if not isinstance(item, dict) or not isinstance(pid := item.get("product_id"), str) or not pid:
            return unknown("incomplete Cisco product identity registry")
        counts[pid] += 1
    if unresolved or len(matches) > 1:
        return unknown(f"no unique exact Cisco {label} product ID")
    if matches:
        product_id, tree_pointer = matches[0]
        if counts[product_id] != 1:
            return unknown(f"duplicate Cisco {label} product ID")
        try:
            affected, contradictions = _status_pointers(vulnerabilities, product_id)
        except ValueError as exc:
            return unknown(str(exc))
        if affected and contradictions:
            return unknown(
                "conflicting or unsupported Cisco product status", tuple(affected + contradictions)
            )
        if affected:
            return Applicability("AFFECTED", "UNKNOWN", advisory_id, digest,
                                 (tree_pointer, *scope_pointers, *affected),
                                 f"exact Cisco {label} version is explicitly known_affected")
    reviewed_fix_scope = restricted or (advisory_id, digest) in (
        REVIEWED_IOS_REVISIONS if asset.product == "ios" else REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS
    )
    if reviewed_fix_scope and all(counts[pid] == 1 for pid in train_releases):
        fixed = _cisco_fixed_result(vulnerabilities, train_releases, product=asset.product,
                                   installed=installed_version, advisory_id=advisory_id, digest=digest)
        if fixed is not None:
            return fixed
    return unknown("no explicit affected or fixed status for this exact Cisco version")
