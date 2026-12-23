"""Resolve a published Cisco first-fixed reference from already imported CSAF."""

from __future__ import annotations

import re

from sqlalchemy import Connection, select

from fortiwatch.cisco_lifecycle import Lifecycle, above_last_train
from fortiwatch.cisco_matching import CiscoMetadata, cisco_finding_metadata
from fortiwatch.cisco_source import BASE_URL, valid_path
from fortiwatch.db import AdvisoryRevision

_MAX_REFERENCE_REVISIONS = 16


def load_first_fixed_reference(connection: Connection, source: CiscoMetadata) -> CiscoMetadata | None:
    target = source.first_fixed_reference
    if not target or source.release_at is None:
        return None
    revisions = connection.execute(select(
        AdvisoryRevision.content_sha256, AdvisoryRevision.source_url, AdvisoryRevision.raw_evidence,
    ).where(
        AdvisoryRevision.vendor == "cisco",
        AdvisoryRevision.vendor_advisory_id == target,
    ).limit(_MAX_REFERENCE_REVISIONS + 1)).all()
    if not 1 <= len(revisions) <= _MAX_REFERENCE_REVISIONS:
        return None
    candidates = []
    for digest, url, raw in revisions:
        if not url.startswith(BASE_URL):
            return None
        try:
            path = valid_path(url.removeprefix(BASE_URL))
            if path.rsplit("/", 1)[-1] != target.lower() + ".json":
                return None
            candidate = cisco_finding_metadata(raw, target)
        except (ValueError, TypeError, RecursionError):
            return None
        if candidate.revision != digest or candidate.release_at is None:
            return None
        candidates.append((candidate.release_at, candidate))
    newest = max(timestamp for timestamp, _ in candidates)
    if newest > source.release_at:
        return None
    eligible = [candidate for timestamp, candidate in candidates if timestamp == newest]
    return eligible[0] if len(eligible) == 1 and eligible[0].branch_fixes else None


_ADVISORY_URL = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"


def incompatible_asa_fix_reference(
    source: CiscoMetadata, reference: CiscoMetadata, lifecycle: Lifecycle,
) -> dict[str, str] | None:
    """Return the earliest vendor-listed ASA fix as context, never a device fix."""
    target = source.first_fixed_reference
    if (not target or target != reference.advisory
            or not re.fullmatch(r"cisco-sa-[A-Za-z0-9.-]{1,55}", target)):
        return None
    if (source.branch_fixes or source.release_at is None or reference.release_at is None
            or reference.release_at > source.release_at):
        return None
    versions = []
    for (product, branch), rule in reference.branch_fixes.items():
        if product != "asa" or branch.endswith(" and earlier"):
            continue
        if rule is None or not above_last_train(rule.version, lifecycle):
            return None
        versions.append(rule.version)
    if not versions:
        return None
    version = min(versions, key=lambda value: tuple(map(int, value.split("."))))
    return {"version": version, "source_url": _ADVISORY_URL + target}
