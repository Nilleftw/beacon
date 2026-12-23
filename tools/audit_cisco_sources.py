"""Bounded opt-in public Cisco CSAF evidence audit, with no database or inventory access."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError

from fortiwatch.cisco_firewall import REVIEWED_FIREWALL_REVISIONS, firewall_relationships
from fortiwatch.cisco_ios import (
    REVIEWED_IOS_MODEL_SCOPES,
    REVIEWED_IOS_REVISIONS,
    REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS,
)
from fortiwatch.cisco_source import (
    MAX_DOCUMENT_BYTES,
    MAX_ITEMS,
    Fetcher,
    _json,
    archive_cisco,
    discover_cisco,
    fetch_cisco,
)

# Previously observed official exports, documented in docs/SOURCES.md.
REFERENCE_PATHS = (
    "2026/cisco-sa-asa-ftd-logging-dos-zxxnesfn.json",
    "2026/cisco-sa-asaftd-tcpdns-dos-p6dunjr5.json",
    "2026/cisco-sa-ios-http-dos-sbv8xrpl.json",
    "2025/cisco-sa-meraki-mx-vpn-dos-sm5gcfm7.json",
    "2026/cisco-sa-hardening-meraki-os-drbex9gh.json",
    "2026/cisco-sa-iosxe-tls-dos-tvgldezl.json",
)
# Filename hints are only for selecting review samples, never for classification.
SAMPLE_GROUPS = ((("asa", "ftd"), 4), (("meraki",), 3), (("ios-",), 2))


def select_meraki_samples(changes: dict[str, str]) -> list[str]:
    # Filename-selected source review only; not a claim of full Meraki coverage.
    return sorted(
        (path for path in changes if "meraki" in path.rsplit("/", 1)[-1]),
        key=lambda path: (datetime.fromisoformat(changes[path]), path),
        reverse=True,
    )[:20]


def select_cisco_coverage_samples(changes: dict[str, str], offset: int = 0) -> list[str]:
    """Bounded filename hints for unreviewed advisory IDs, never applicability."""
    if not 0 <= offset < MAX_ITEMS:
        raise ValueError("Cisco audit offset outside allowed bounds")
    reviewed = {advisory_id.casefold() for advisory_id, _ in (
        REVIEWED_FIREWALL_REVISIONS | REVIEWED_IOS_REVISIONS | REVIEWED_IOS_MODEL_SCOPES.keys()
        | REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS
    )}
    ordered = sorted(
        (path for path in changes if Path(path).stem.casefold() not in reviewed),
        key=lambda path: (datetime.fromisoformat(changes[path]), path),
        reverse=True,
    )
    firewall = [path for path in ordered if any(hint in Path(path).name for hint in ("asa", "ftd"))]
    firewall_set = set(firewall)
    ios = [path for path in ordered if "ios-" in Path(path).name and path not in firewall_set]
    return firewall[offset:offset + 10] + ios[offset:offset + 10]


def select_samples(changes: dict[str, str]) -> list[str]:
    ordered = sorted(changes, key=lambda path: (datetime.fromisoformat(changes[path]), path),
                     reverse=True)
    selected = list(REFERENCE_PATHS)
    for hints, limit in SAMPLE_GROUPS:
        candidates = [path for path in ordered if path not in selected
                      and any(hint in path.rsplit("/", 1)[-1] for hint in hints)]
        selected.extend(candidates[:limit])
    return selected


def describe(raw: bytes) -> dict[str, object]:
    """Summarize observed structure, not completeness or applicability."""
    doc = _json(raw, MAX_DOCUMENT_BYTES)
    if not isinstance(doc, dict):
        raise ValueError("invalid Cisco document")
    tree = doc.get("product_tree")
    header = doc.get("document")
    tree = tree if isinstance(tree, dict) else {}
    header = header if isinstance(header, dict) else {}
    branches = tree.get("branches")
    families: set[str] = set()
    family_ids: dict[str, list[str]] = {}
    packs: dict[str, list[list[str]]] = {}
    nodes = [(node, ()) for node in branches] if isinstance(branches, list) else []
    visited = 0
    while nodes:
        node, parents = nodes.pop()
        visited += 1
        if visited > 10_000 or len(parents) > 8:
            raise ValueError("audit tree limit exceeded")
        if not isinstance(node, dict):
            continue
        category, name = node.get("category"), node.get("name")
        if not isinstance(category, str) or not isinstance(name, str):
            continue
        path = (*parents, (category, name))
        if category == "product_family":
            families.add(name)
            product = node.get("product")
            if isinstance(product, dict) and isinstance(pid := product.get("product_id"), str):
                family_ids.setdefault(pid, []).append(name)
        if category == "service_pack":
            family = next((label for kind, label in path if kind == "product_family"), None)
            if family is not None:
                examples = packs.setdefault(family, [])
                if len(examples) < 3:
                    examples.append([label for _, label in path])
        children = node.get("branches")
        if isinstance(children, list):
            nodes.extend((child, path) for child in reversed(children))

    relations = firewall_relationships(tree)
    hardware = Counter(relation.hardware for relation in relations.values())
    vulnerabilities = doc.get("vulnerabilities")
    statuses: Counter[str] = Counter()
    cves: set[str] = set()
    family_statuses: list[dict[str, object]] = []
    affected_relations: Counter[str] = Counter()
    if isinstance(vulnerabilities, list):
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            cve = vulnerability.get("cve")
            if isinstance(cve, str):
                cves.add(cve)
            status = vulnerability.get("product_status")
            if not isinstance(status, dict):
                continue
            for key, ids in status.items():
                if not isinstance(ids, list):
                    continue
                statuses[key] += len(ids)
                if key == "known_affected":
                    for pid in ids:
                        if isinstance(pid, str) and pid in relations:
                            relation = relations[pid]
                            affected_relations[f"{relation.family} | {relation.hardware}"] += 1
                # Review metadata only; this deliberately does not resolve
                # version IDs, ambiguous IDs or infer any asset verdict.
                matched_families = sorted({
                    family_ids[pid][0] for pid in ids
                    if isinstance(pid, str) and len(family_ids.get(pid, [])) == 1
                })
                if matched_families:
                    family_statuses.append({
                        "cve": cve if isinstance(cve, str) else None,
                        "status": key,
                        "families": matched_families,
                    })
    notes = header.get("notes")
    note_metadata = [
        {"category": note.get("category"), "title": note.get("title"),
         "text_length": len(note["text"]) if isinstance(note.get("text"), str) else None}
        for note in notes if isinstance(note, dict)
    ] if isinstance(notes, list) else []
    return {
        "title": header.get("title"),
        "families": sorted(families),
        "service_pack_examples": packs,
        "resolved_firewall_relationships": len(relations),
        "hardware_relationship_counts": dict(hardware),
        "known_affected_relationship_counts": dict(affected_relations),
        "status_reference_counts": dict(statuses),
        "direct_family_statuses": family_statuses,
        "cves": sorted(cves),
        "note_metadata": note_metadata,
        "coverage": "SAMPLE_ONLY",
    }


def audit(
    root: Path, fetch: Fetcher = fetch_cisco, *, meraki: bool = False,
    cisco_coverage: bool = False, offset: int = 0,
) -> dict[str, object]:
    if (meraki and cisco_coverage) or (offset != 0 and not cisco_coverage):
        raise ValueError("Cisco audit sample options are mutually exclusive")
    if not 0 <= offset < MAX_ITEMS:
        raise ValueError("Cisco audit offset outside allowed bounds")
    root.mkdir(parents=True, exist_ok=True)
    report: dict[str, object] = {"coverage": "SAMPLE_ONLY", "signature_verified": False,
                                 "observed_at": datetime.now(UTC).isoformat()}
    try:
        _, changes, snapshot = discover_cisco(root, fetch)
    except (OSError, ValueError, HTTPException) as exc:
        report.update(discovery_error=type(exc).__name__, detail=str(exc)[:300], failures=1)
        return report
    if cisco_coverage:
        paths = select_cisco_coverage_samples(changes, offset)
        report.update(sample_scope="FIREWALL_IOS_CANDIDATES", sample_offset=offset)
    elif meraki:
        paths = select_meraki_samples(changes)
        report["sample_scope"] = "MERAKI_CANDIDATES"
    else:
        paths = select_samples(changes)
        report["sample_scope"] = "GENERAL"
    if not paths:
        report.update(failures=1, detail="no candidates in selected sample")
        return report
    report.update(indexed_count=len(changes), changes_sha256=snapshot, attempted=len(paths))
    samples: list[dict[str, object]] = []
    failures = 0
    for path in paths:
        sample: dict[str, object] = {"path": path, "change_time": changes.get(path)}
        try:
            if path not in changes:
                raise ValueError("reference export not indexed")
            identity, raw, _ = archive_cisco(root, path, fetch)
            sample.update(identity)
            sample.update(describe(raw))
        except (OSError, ValueError, HTTPException) as exc:
            failures += 1
            sample.update(error=type(exc).__name__, detail=str(exc)[:300])
            if isinstance(exc, HTTPError):
                sample["http_status"] = exc.code
        samples.append(sample)
        # One JSON object per line; escape untrusted control characters in logs.
        print(json.dumps(sample, sort_keys=True), flush=True)
    report.update(samples=samples, failures=failures, verified=len(paths) - failures)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--meraki", action="store_true", help="review up to 20 Meraki filename candidates")
    scope.add_argument(
        "--cisco-coverage", action="store_true", help="review up to 10 firewall and 10 IOS candidates",
    )
    parser.add_argument("--offset", type=int, default=0, help="per-group offset for Cisco coverage sample")
    args = parser.parse_args()
    if not 0 <= args.offset < MAX_ITEMS or (args.offset and not args.cisco_coverage):
        parser.error("--offset requires --cisco-coverage and a bounded nonnegative offset")
    report = audit(args.archive, meraki=args.meraki, cisco_coverage=args.cisco_coverage, offset=args.offset)
    (args.archive / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                              encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "samples"}, sort_keys=True))
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
