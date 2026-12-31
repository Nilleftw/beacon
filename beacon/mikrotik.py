"""Conservative RouterOS evidence interpretation.

Third-party CNA records are not automatically vendor authority. Reviewed scope
hashes tie exact affected rows to a corroborating MikroTik security notice.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

PRODUCT_ALIASES = {"routeros": "routeros"}
_STABLE = re.compile(r"(?:[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3}))?")
_CERT_PL = "4bb8329e-dd38-46c1-aafb-9bf32bcb93c6"
_VULNCHECK = "83251b91-4cc7-4094-a5c7-464a1b83ea10"
_SEPTEMBER = "https://mikrotik.com/supportsec/september-2026-vulnerability/"
_COMMON_SCOPE = "7463b6af56a40e9f10a0b80202cdf34ee579eeaf9356dd4653d57e09a0e8af00"
_REVIEWED = {
    "CVE-2026-67276": (
        _CERT_PL,
        "50d4f5826adeae6170b802c046443536b2c297bf6ba6ffd82ca52fffb0197247",
        _SEPTEMBER,
    ),
    "CVE-2026-67277": (_CERT_PL, _COMMON_SCOPE, _SEPTEMBER),
    "CVE-2026-67278": (
        _CERT_PL,
        "b57415eacb5c712a7bb435aafb73ffad137c196aae83b9225c50fd1c8bf65c8d",
        _SEPTEMBER,
    ),
    "CVE-2026-67279": (_CERT_PL, _COMMON_SCOPE, _SEPTEMBER),
    "CVE-2026-67281": (
        _CERT_PL,
        "4c649bc556f77752ebf37f25f73779cb404dbf5ce74c1087f1bd6997fd789be1",
        _SEPTEMBER,
    ),
    "CVE-2026-86060": (_CERT_PL, _COMMON_SCOPE, _SEPTEMBER),
    "CVE-2026-89020": (
        _VULNCHECK,
        "bf753a4971c6106b83839f357243bda55ad549b23ef3a3bd042027eea8c15f03",
        "https://mikrotik.com/supportsec/cve-2026-89020/",
    ),
}


def authoritative(cna: dict[str, Any], cve_id: str) -> bool:
    reviewed = _REVIEWED.get(cve_id)
    if reviewed is None:
        return False
    org, scope_hash, url = reviewed
    provider = cna.get("providerMetadata")
    refs = cna.get("references")
    affected = cna.get("affected")
    if (
        not isinstance(provider, dict)
        or provider.get("orgId") != org
        or not isinstance(refs, list)
        or not isinstance(affected, list)
        or not any(isinstance(ref, dict) and ref.get("url") == url for ref in refs)
    ):
        return False
    serialized = json.dumps(affected, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode()).hexdigest() == scope_hash


def version(value: object) -> tuple[int, int, int] | None:
    """Stable numeric version; two parts are the release with zero patch."""
    if not isinstance(value, str) or not _STABLE.fullmatch(value):
        return None
    parts = [int(x) for x in value.split(".")]
    return parts[0], parts[1], parts[2] if len(parts) == 3 else 0


def evaluate_row(row: dict[str, Any], installed: str) -> tuple[str, str | None, str] | None:
    """Interpret a reviewed unqualified RouterOS row, never a cross-train fix.

    Caller must independently establish authoritative CNA scope. Default
    unaffected is restricted to the explicitly bounded ending release train;
    an unspecified or higher/lower train is not proof of safety.
    """
    actual = version(installed)
    if actual is None or actual[0] not in {6, 7}:
        return None
    if set(row) - {"vendor", "product", "versions", "defaultStatus", "cpes"}:
        return None
    if (
        str(row.get("vendor", "")).casefold() != "mikrotik"
        or str(row.get("product", "")).casefold() != "routeros"
        or row.get("cpes")
    ):
        return None
    rules = row.get("versions")
    default = row.get("defaultStatus", "unknown")
    if not isinstance(rules, list) or not rules or default not in {"affected", "unknown", "unaffected"}:
        return None
    parsed = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict) or set(rule) - {
            "version",
            "status",
            "versionType",
            "lessThan",
            "lessThanOrEqual",
        }:
            return None
        lower = version(rule.get("version"))
        status = rule.get("status")
        if lower is None or status not in {"affected", "unaffected", "unknown"}:
            return None
        exclusive = "lessThan" in rule
        inclusive = "lessThanOrEqual" in rule
        if exclusive and inclusive:
            return None
        upper = (
            version(rule.get("lessThan" if exclusive else "lessThanOrEqual"))
            if exclusive or inclusive
            else lower
        )
        if (
            upper is None
            or upper[0] != lower[0]
            or upper < lower
            or (exclusive and upper == lower)
            or ((exclusive or inclusive) and rule.get("versionType") not in {"custom", "semver"})
        ):
            return None
        parsed.append((index, lower, upper, exclusive, status))

    def matches(value: tuple[int, int, int]) -> list[tuple[int, tuple[int, int, int], bool, str]]:
        return [
            (i, high, exc, state)
            for i, low, high, exc, state in parsed
            if low <= value and (value < high if exc else value <= high)
        ]

    def after_bound(value: tuple[int, int, int]) -> bool:
        return default == "unaffected" and any(
            high[:2] == value[:2] and high <= value and exc and state == "affected"
            for _, _, high, exc, state in parsed
        )

    found = matches(actual)
    states = {state for _, _, _, state in found}
    if not found:
        return ("unaffected", None, "/defaultStatus") if after_bound(actual) else None
    if len(states) != 1 or "unknown" in states:
        return None
    state = next(iter(states))
    fixed_candidates = {
        str(rules[i]["lessThan"])
        for i, upper, exclusive, _ in found
        if state == "affected"
        and exclusive
        and upper[:2] == actual[:2]
        and after_bound(upper)
        and not matches(upper)
    }
    fixed = next(iter(fixed_candidates)) if len(fixed_candidates) == 1 else None
    return state, fixed, f"/versions/{found[0][0]}"
