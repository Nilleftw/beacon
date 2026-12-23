"""Display-only projections of validated advisory catalog sources."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import cast

from sqlalchemy import Connection, select

from fortiwatch.db import KevEntry, KevSnapshot
from fortiwatch.kev import CVE_PATTERN, KEV_URL

_RELEASE = r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}"
_ENTRY = re.compile(
    rf"(Forti[A-Za-z0-9][A-Za-z0-9 _()-]{{0,79}}?) "
    r"(?:(?P<all_branch>[0-9]{1,4}\.[0-9]{1,4}) all versions|"
    rf"(?P<exact>{_RELEASE})|>=(?P<lower>{_RELEASE})\|<=(?P<upper>{_RELEASE}))"
)
_MAX_DISPLAY_RANGES = 160


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.split(" ", 1)[0].split(".")))


def affected_ranges_by_vulnerability(entries: list[dict[str, object]]) -> dict[str, object]:
    """Project exact vendor-positive versions/ranges from normalized Fortinet CSAF.

    The caller passes only source-validated, bounded entries from normalize_csaf.
    Unsupported shapes stay omitted; this does not change matcher decisions.
    """
    result: dict[str, dict[str, list[str]]] = {}
    incomplete = False
    count = 0
    for index, entry in enumerate(entries):
        branches: dict[str, set[str]] = {}
        for rule in cast(list[dict[str, object]], entry["rules"]):
            if rule.get("source_status") != "known_affected":
                continue
            product_id = rule.get("product_id")
            match = _ENTRY.fullmatch(product_id) if isinstance(product_id, str) else None
            if match is None:
                incomplete = True
                continue
            label, all_branch, exact, lower, upper = match.groups()
            if all_branch:
                branch, value = all_branch, f"{all_branch} (all versions)"
            else:
                start, end = exact or lower, exact or upper
                branch = start.rsplit(".", 1)[0]
                if end.rsplit(".", 1)[0] != branch or _version_key(start) > _version_key(end):
                    incomplete = True
                    continue
                value = start if start == end else f"{start} through {end}"
            key = f"{label} {branch}"
            if value in branches.get(key, ()):
                continue
            if count >= _MAX_DISPLAY_RANGES:
                incomplete = True
                continue
            branches.setdefault(key, set()).add(value)
            count += 1
        if branches:
            result[str(index)] = {
                key: sorted(values, key=lambda value: (_version_key(value), value))
                for key, values in branches.items()
            }
    return {"entries": result, "incomplete": incomplete}


def catalog_kev_matches(connection: Connection, cves: Iterable[str]) -> frozenset[str] | None:
    """Return exact positive matches in the latest validated official CISA catalog."""
    snapshot = connection.scalar(select(KevSnapshot.sha256).where(
        KevSnapshot.source_url == KEV_URL,
    ).order_by(KevSnapshot.released_at.desc(), KevSnapshot.imported_at.desc(),
               KevSnapshot.sha256.desc()).limit(1))
    if snapshot is None:
        return None
    ids = {cve for cve in cves if CVE_PATTERN.fullmatch(cve)}
    if not ids:
        return frozenset()
    return frozenset(connection.scalars(select(KevEntry.cve).where(
        KevEntry.snapshot_sha256 == snapshot, KevEntry.cve.in_(ids),
    )))
