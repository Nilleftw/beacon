"""Display evidence only. No status, exposure, or upgrade-target decisions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fortiwatch.cisco_firewall import (
    ASA_5500X_SERIES,
    FIREWALL_PRODUCTS,
    asa_5500x_final_train,
    asa_5500x_platform_matches,
    asa_train_within,
    canonical_firewall_release,
    firewall_hardware,
    firewall_relationships,
)
from fortiwatch.cisco_matching import CiscoMetadata, reviewed_firewall_model
from fortiwatch.cisco_source import _json

# Reviewed intersection of our CSAF hardware names and Cisco's OSType platform aliases.
ALIASES = {
    "Cisco Firepower 1000 Series": "FPR1000",
    "Cisco Firepower 2100 Series": "FPR2100",
    "Cisco Firepower 4100 Series": "FPR4100",
    "Cisco Secure Firewall 3100 Series": "FWL3100",
    "Cisco Adaptive Security Virtual Appliance (ASAv)": "ASAV",
}


def release_sequence(version: str) -> tuple[str, ...]:
    """Partition numeric maintenance releases and individual build sequences."""
    return tuple(version.split(".")[:-1])


@dataclass(frozen=True)
class Scope:
    os: str
    hardware: str
    installed: str
    advisory: str
    revision: str
    final_train: tuple[int, int] | None = None

    def supports(self, version: str) -> bool:
        if self.hardware != ASA_5500X_SERIES:
            return True
        return self.final_train is not None and asa_train_within(version, self.final_train)

    @property
    def key(self) -> str:
        # No customer identity, asset key, hostname or unvalidated string in a path.
        return hashlib.sha256(
            json.dumps([self.os, self.hardware, self.installed, self.advisory, self.revision]).encode()
        ).hexdigest()

    def fix(self, value: object) -> str | None:
        if not isinstance(value, str) or len(value) > 40:
            return None
        release = canonical_firewall_release(self.os, value)
        if not release or not self.supports(release):
            return None
        old, new = (tuple(map(int, v.split("."))) for v in (self.installed, release))
        if release_sequence(self.installed) != release_sequence(release) or new <= old:
            return None
        return release


def scope_for(row: dict[str, Any]) -> Scope | None:
    if (
        row.get("vendor") != "cisco"
        or row.get("evaluation_stale") is not False
        or row.get("workflow_state") == "RECHECK_PENDING"
        or row.get("retired_at")
        or row.get("match_state") != "AFFECTED"
        or row.get("edition")
    ):
        return None
    os_type, model = row.get("product"), row.get("model")
    if os_type not in FIREWALL_PRODUCTS or not isinstance(model, str):
        return None
    aid, sha = row.get("vendor_advisory_id"), row.get("latest_revision_sha256")
    if not isinstance(aid, str) or not isinstance(sha, str):
        return None
    reviewed = reviewed_firewall_model(os_type, model, aid, sha).upper()
    chassis = "FPR-1010" if reviewed == "FPR1010" else reviewed
    hardware = firewall_hardware(os_type, chassis)
    if not hardware:
        return None
    platform = row.get("platform")
    final_train = None
    if hardware == ASA_5500X_SERIES:
        final_train = asa_5500x_final_train(model)
        if platform is not None and not isinstance(platform, str):
            return None
        if not asa_5500x_platform_matches(model, platform):
            return None
    elif platform not in (None, "", hardware, hardware.removeprefix("Cisco "), model, chassis,
                          ALIASES.get(hardware)):
        return None
    raw = row.get("version")
    if (
        not isinstance(raw, str)
        or len(raw) > 40
        or not re.fullmatch(r"cisco-sa-[A-Za-z0-9.-]{1,55}", aid)
        or not re.fullmatch("[0-9a-f]{64}", sha)
    ):
        return None
    version = canonical_firewall_release(os_type, raw)
    if not version:
        return None
    scope = Scope(os_type, hardware, version, aid, sha, final_train)
    return scope if scope.supports(version) else None


def _resolve_source(
    scope: Scope, source: CiscoMetadata, reference: CiscoMetadata | None,
) -> tuple[str | None, str | None, bool]:
    """Return an exact or branch fix, its provenance, and exact lookup eligibility."""
    if ((scope.advisory, scope.revision) != (source.advisory, source.revision)
            or not scope.supports(scope.installed)):
        return None, None, False
    links = firewall_relationships(source.product_tree)
    relevant = {
        pid: rel.version
        for pid, rel in links.items()
        if rel.family == FIREWALL_PRODUCTS[scope.os] and rel.hardware == scope.hardware
    }
    ids = [pid for pid, version in relevant.items() if version == scope.installed]
    if len(ids) != 1 or not 1 <= len(source.entries) <= 100:
        return None, None, False
    installed_id = ids[0]
    sequence = release_sequence(scope.installed)
    train = ".".join(scope.installed.split(".")[:2])
    branch = (scope.os, train)
    tables = source.branch_fixes
    if (reference and source.first_fixed_reference == reference.advisory
            and source.release_at and reference.release_at and reference.release_at <= source.release_at):
        tables = {**reference.branch_fixes, **source.branch_fixes}
        for key in source.branch_fixes.keys() & reference.branch_fixes.keys():
            if source.branch_fixes[key] != reference.branch_fixes[key]:
                tables[key] = None
    rule = tables.get(branch)
    if rule is None and (
        branch in tables or any(
            os == scope.os and label.endswith(" and earlier")
            and tuple(map(int, train.split("."))) <= tuple(map(int, label.split()[0].split(".")))
            for os, label in tables
        )
    ):
        return None, None, False
    # The source delegates the destination releases, not another advisory's
    # affected hotfix exceptions. Those require an explicit local table row.
    exact_hotfix = rule and scope.installed in rule.affected_hotfixes
    if rule and exact_hotfix and (branch not in source.branch_fixes or not scope.supports(rule.version)):
        return None, None, False
    if rule and not exact_hotfix and not scope.fix(rule.version):
        # A newer build may be a separate hotfix. Reuse applies only to
        # exact documented exceptions and older builds in the same sequence.
        if release_sequence(rule.version) == sequence:
            return None, None, False
        rule = None
    fixes: set[str] = set()
    affected = False
    missing = False
    for entry in source.entries:
        status = entry.get("product_status")
        if not isinstance(status, dict) or not all(
            isinstance(items, list) and all(isinstance(pid, str) for pid in items)
            for items in status.values()
        ):
            return None, None, False
        installed_status = {key for key, values in status.items() if installed_id in values}
        if installed_status == {"known_not_affected"}:
            continue
        if not installed_status and not any(
            pid in relevant for values in status.values() for pid in values
        ):
            continue
        if installed_status != {"known_affected"}:
            return None, None, False
        affected = True
        first_fixed = status.get("first_fixed", [])
        fixed = status.get("fixed", [])
        if any(pid not in links for pid in first_fixed + fixed):
            return None, None, False
        candidates = {
            relevant[pid]
            for pid in first_fixed
            if pid in relevant and release_sequence(relevant[pid]) == sequence
        }
        if candidates:
            if len(candidates) != 1:
                return None, None, False
            version = next(iter(candidates))
            if rule:
                if version != rule.version:
                    return None, None, False
            elif not scope.fix(version):
                return None, None, False
            fixes.add(version)
        elif rule:
            fixes.add(rule.version)
        else:
            missing = True

        # A first fix cannot also be affected, excluded, or under investigation
        # for this exact advisory entry and platform.
        if fixes and any(
            relevant.get(pid) in fixes
            for key, values in status.items()
            if key not in {"first_fixed", "fixed", "recommended"}
            for pid in values
        ):
            return None, None, False
        for pid in fixed:
            other = relevant.get(pid)
            if not other or len(other) > 40 or canonical_firewall_release(scope.os, other) != other:
                continue
            if release_sequence(other) == sequence and any(
                tuple(map(int, other.split("."))) < tuple(map(int, fix.split("."))) for fix in fixes
            ):
                return None, None, False
    if not affected:
        return None, None, False
    if fixes:
        if len(fixes) != 1 or missing:
            return None, None, False
        return next(iter(fixes)), "advisory" if rule else "csaf", False
    return None, None, missing and scope.hardware in ALIASES


def source_fix(
    scope: Scope, source: CiscoMetadata, reference: CiscoMetadata | None = None,
) -> tuple[str | None, bool]:
    version, _, lookup = _resolve_source(scope, source, reference)
    return version, lookup


def cache_dir() -> Path:
    if directory := os.getenv("FW_CISCO_CHECKER_CACHE"):
        return Path(directory)
    return Path.home() / ".local/state/fortiwatch/cisco-fixes"


def cached(scope: Scope) -> tuple[str | None, bool]:
    try:
        path = cache_dir() / scope.key
        with path.open("rb") as stream:
            obj = _json(stream.read(1025), 1024)
        if (
            isinstance(obj, dict)
            and obj.get("key") == scope.key
            and time.time() < obj["expires"] <= time.time() + 86401
        ):
            version = obj["version"]
            if version is None:
                return None, True
            if fix := scope.fix(version):
                return fix, True
    except (OSError, KeyError, TypeError, ValueError):
        pass
    return None, False


def display_fix(
    row: dict[str, Any], source: CiscoMetadata, memo: dict[Scope, tuple[str | None, str | None]],
    reference: CiscoMetadata | None = None,
) -> None:
    scope = scope_for(row)
    if not scope:
        return
    if scope not in memo:
        version, source_name, lookup = _resolve_source(scope, source, reference)
        exact, _ = cached(scope) if version or lookup else (None, False)
        if version and exact and version != exact:
            version = None
        elif lookup:
            version, source_name = exact, "checker"
        memo[scope] = (version, source_name)
    version, source_name = memo[scope]
    if version and source_name:
        row["cisco_first_fixed"] = {
            "version": version,
            "source": source_name,
            "platform": scope.hardware,
            "revision": scope.revision,
            "advisory": scope.advisory,
            "installed": row["version"],
            "model": row["model"],
            "recorded_platform": row.get("platform"),
            "product": scope.os,
        }
