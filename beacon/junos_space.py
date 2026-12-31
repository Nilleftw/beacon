"""Reviewed base-platform CNA version scopes; never a Junos OS comparator."""
import hashlib
import json
import re
from typing import Any

# Exact reviewed CNA evidence, not the whole CVE document: enrichment-only
# revisions do not change the reviewed platform/version claim.
REVIEWED = {
    "CVE-2025-59978": ("bd84e63beaae448bbc59439f9a9487979d055db27df610f8afcfc2e37d51f514", "24.1R4"),
    "CVE-2026-21907": ("e97b94c28fa0696ca9b0c8f13f9addda8215c36c80ab210a2ecf652a85840fb1", "24.1R5"),
}
VERSION = re.compile(r"([1-9][0-9])\.(0|[1-9][0-9]?)R([1-9][0-9]?)")


def key(value: str) -> tuple[int, int, int] | None:
    match = VERSION.fullmatch(value)
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def evaluate(cve: str, cna: dict[str, Any], version: str) -> tuple[str, str, str | None] | None:
    """Only these reviewed CNA revisions establish all-version base-release scope."""
    expected = REVIEWED.get(cve)
    actual = key(version)
    if expected is None or actual is None:
        return None
    digest = hashlib.sha256(json.dumps(
        cna, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()).hexdigest()
    if digest != expected[0]:
        return None
    floor = key(expected[1])
    if floor is None:
        return None
    if actual < floor:
        return "AFFECTED", "/containers/cna/affected/0/versions/0", expected[1]
    return "NOT_AFFECTED", "/containers/cna/affected/0/defaultStatus", None
