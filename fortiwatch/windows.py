"""Conventional x64 Windows Server LTSC evidence. No network or database access."""

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any
from xml.etree import ElementTree as ET

from fortiwatch.matching import Applicability, AssetSoftware
from fortiwatch.windows_components import OS_PATCH_TAGS

RELEASES = "https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info"
API = "https://api.msrc.microsoft.com/cvrf/v3.0/"
BRANCHES = {"2019": "17763", "2022": "20348", "2025": "26100"}
PRODUCTS = {
    str(first + core): f"Windows Server {year}" + (" (Server Core installation)" if core else "")
    for year, first in (("2019", 11571), ("2022", 11923), ("2025", 12436))
    for core in (0, 1)
}
# Only reviewed OS component tags. Server roles and optional components need more evidence.
COMPONENTS = {"Windows Kernel", "Windows Kernel Memory", "Windows Kernel-Mode Drivers",
              "Windows NTFS", "Windows Win32 Kernel Subsystem", "Windows Common Log File System Driver"}



# Policy, not a Microsoft guarantee. A recheck must not refresh an old observation.
EVIDENCE_MAX_AGE = timedelta(days=7)
MATCHER_REVISION = "windows-ltsc-v3"
RELEASE_CATALOG_REVISION = 2
# Reviewed separately serviced WinRE packages, never compared with the OS build.
# The exact product, KB and build still have to appear in the MSRC Vendor Fix.
# https://support.microsoft.com/help/5042322
# https://support.microsoft.com/help/5046399
WINRE_FIXES = {
    ("KB5042322", "20348.2201"): frozenset({"11923", "11924"}),
    ("KB5046399", "20348.2751"): frozenset({"11923", "11924"}),
}
OLD_RELEASE_CONFLICT = "MSRC fix and LTSC monthly release evidence do not agree"



def max_age_setting(name: str) -> timedelta:
    value = os.environ.get(name, str(EVIDENCE_MAX_AGE.days))
    if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= 365:
        raise ValueError(f"{name} must be 1–365 days")
    return timedelta(days=int(value))


@dataclass(frozen=True)
class WindowsEvidence:
    """One read of the official release catalog for an entire evaluation or read operation."""

    releases: dict[str, tuple[str, str]]
    branch_revisions: dict[str, str]
    fresh_cves: frozenset[str]
    now: datetime
    observation_max_age: timedelta

    @classmethod
    def from_catalog(cls, releases: dict[str, tuple[str, str]], *,
                     fresh: frozenset[str] = frozenset(),
                     now: datetime | None = None) -> "WindowsEvidence":
        branches = {
            branch: hashlib.sha256(json.dumps(
                {build: value for build, value in releases.items() if build.startswith(branch + ".")},
                sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest() for branch in BRANCHES.values()
        }
        return cls(releases, branches, fresh, now or datetime.now(UTC),
                   max_age_setting("BEACON_WINDOWS_OBSERVATION_MAX_AGE_DAYS"))

    def fingerprint(self, product: str, build: str, reason: object) -> str:
        # A proven verdict uses exactly the installed and target catalog rows. Adding
        # next month's release leaves it unchanged. An unknown verdict can become
        # decidable when a missing build is added; track the relevant branch then.
        installed = build_number(build, product) if product in PRODUCTS else None
        update = verified_update(reason)
        if update:
            fixed, _ = update
            basis: object = (installed, self.releases.get(installed or ""),
                             fixed, self.releases.get(fixed))
        elif reason == "MSRC explicitly lists this product as known not affected":
            basis = (installed, self.releases.get(installed or ""))
        else:
            branch = BRANCHES.get(PRODUCTS.get(product, "").split()[2]) if product in PRODUCTS else None
            basis = self.branch_revisions.get(branch or "")
        return hashlib.sha256(json.dumps(
            [MATCHER_REVISION + ("-release-evidence-v2" if reason == OLD_RELEASE_CONFLICT else ""), basis],
            sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()

    def observation_stale(self, timestamp: object) -> bool:
        return (not isinstance(timestamp, datetime) or timestamp.tzinfo is None
                or timestamp > self.now
                or timestamp < self.now - self.observation_max_age)

    def source_stale(self, cve: str) -> bool:
        return cve not in self.fresh_cves

def catalog(html: str) -> dict[str, tuple[str, str]]:
    rows: dict[str, tuple[str, str]] = {}
    history = html.split('id="windows-server-hotpatch-calendar"')[0]
    for year, branch in BRANCHES.items():
        marker = f"<strong>Windows Server {year} (OS build {branch})</strong>"
        table = history.partition(marker)[2].partition("</table>")[0]
        for row in table.split("</tr>"):
            cells = [re.sub("<[^>]+>", "", c).strip() for c in re.findall("<td>(.*?)</td>", row, re.S)]
            if len(cells) != 5 or cells[0] != "LTSC":
                continue
            _, kind, day, build, kb = cells
            if (kind not in {day[:7] + " B", day[:7] + " OOB"}
                    or not re.fullmatch(branch + r"\.[1-9][0-9]{0,6}", build)
                    or not re.fullmatch(r"KB[0-9]{7}", kb)):
                continue
            date.fromisoformat(day)
            if rows.setdefault(build, (day, kb)) != (day, kb):
                raise ValueError("conflicting monthly build")
        if not any(b.startswith(branch + ".") for b in rows):
            raise ValueError(f"missing LTSC history for {year}")
    return rows


def parse_month(raw: bytes, month: str) -> dict[str, dict[str, Any]]:
    if b"<!DOCTYPE" in raw or b"\0" in raw:
        raise ValueError("unexpected CVRF encoding or DTD")
    root = ET.fromstring(raw)
    for node in root.iter():
        node.tag = node.tag.split("}")[-1]
    tracking = root.find("DocumentTracking")
    if (tracking is None or tracking.findtext("Identification/ID") != month
            or tracking.findtext("Status") != "Final"):
        raise ValueError("unconfirmed release")
    names: dict[str, set[str]] = {}
    for node in root.findall("ProductTree//FullProductName"):
        names.setdefault(node.get("ProductID", ""), set()).add(node.text or "")
    records: dict[str, dict[str, Any]] = {}
    for v in root.findall("Vulnerability"):
        cve = v.findtext("CVE") or ""
        if not re.fullmatch("CVE-[0-9]{4}-[0-9]{4,}", cve):
            continue
        products: dict[str, Any] = {}
        for pid in PRODUCTS.keys() & {n.text or "" for n in v.iter("ProductID")}:
            def scoped(path: str, product: str = pid) -> list[ET.Element]:
                return [n for n in v.findall(path) if product in [p.text for p in n.findall("ProductID")]]

            products[pid] = {
                "names": sorted(names.get(pid, set())),
                "statuses": [n.get("Type") for n in scoped("ProductStatuses/Status")],
                "severity": [n.findtext("Description") for n in scoped("Threats/Threat")
                             if n.get("Type") == "Severity"],
                "impacts": [n.findtext("Description") for n in scoped("Threats/Threat")
                            if n.get("Type") == "Impact"],
                "scores": [(n.findtext("Vector"), n.findtext("BaseScore"))
                           for n in scoped("CVSSScoreSets/ScoreSet")],
                "fixes": [{k: n.findtext(k) for k in ("Description", "FixedBuild", "SubType", "URL")}
                          for n in scoped("Remediations/Remediation") if n.get("Type") == "Vendor Fix"],
            }
        if products:
            if cve in records:
                raise ValueError("duplicate MSRC CVE")
            # CVRF document revision dates are an index checkpoint, not a CVE's
            # publication/update dates. Keep them separate so unrelated document
            # changes do not replace every finding's advisory revision.
            history = v.findall("RevisionHistory/Revision")
            dates = [(n.findtext("Date"), n.findtext("Number")) for n in history if n.findtext("Date")]
            dates.sort(key=lambda item: datetime.fromisoformat(item[0] or "").replace(tzinfo=UTC))
            records[cve] = {
                "month": month, "cve": cve, "title": v.findtext("Title"),
                "components": [n.text for n in v.findall("Notes/Note[@Type='Tag']")],
                "products": products,
                "published": dates[0][0] if dates else tracking.findtext("InitialReleaseDate"),
                "updated": dates[-1][0] if dates else tracking.findtext("CurrentReleaseDate"),
                "revision": dates[-1][1] if dates else tracking.findtext("RevisionHistory/Revision/Number"),
                "vulnerability_revision": bool(dates),
                "document_updated": tracking.findtext("CurrentReleaseDate"),
            }
    if not records:
        raise ValueError("no supported product evidence")
    return records



MSRC_SEVERITIES = {"Critical": "CRITICAL", "Important": "HIGH", "Moderate": "MEDIUM", "Low": "LOW"}


def rating(evidence: dict[str, Any]) -> tuple[str | None, float | None]:
    grades = set(evidence.get("severity", []))
    severity = next((label for grade, label in MSRC_SEVERITIES.items() if grade in grades), None)
    scores = set()
    for vector, score in evidence.get("scores", []):
        if (isinstance(vector, str) and vector.startswith("CVSS:3.1/")
                and isinstance(score, str) and re.fullmatch(r"[0-9](?:\.[0-9])?|10(?:\.0)?", score)):
            scores.add(float(score))
    return severity, next(iter(scores)) if len(scores) == 1 else None


def advisory_rating(record: dict[str, Any]) -> tuple[str | None, float | None]:
    products = [item for product, item in record["products"].items() if product in PRODUCTS
                and item["names"] == [PRODUCTS[product]] and item["statuses"] == ["Known Affected"]]
    ratings = [rating(item) for item in products]
    severities = {severity for severity, _ in ratings}
    severity = next((label for label in MSRC_SEVERITIES.values() if label in severities), None)
    scores = {score for _, score in ratings}
    return severity, next(iter(scores)) if len(scores) == 1 else None


def advisory_facts(record: dict[str, Any]) -> dict[str, list[str]]:
    products = [item for product, item in record["products"].items() if product in PRODUCTS
                and item["names"] == [PRODUCTS[product]] and item["statuses"] == ["Known Affected"]]
    impacts = sorted({impact for item in products for impact in item.get("impacts", [])
                      if isinstance(impact, str) and len(impact) <= 140})
    privilege_by_vector = {"N": "No privileges required (CVSS)", "L": "Low privileges required (CVSS)",
                           "H": "High privileges required (CVSS)"}
    privileges = set()
    vectors = set()
    for item in products:
        for vector, _ in item.get("scores", []):
            if isinstance(vector, str) and vector.startswith("CVSS:3.1/"):
                vectors.add(vector)
                match = re.search(r"/PR:([NLH])(?:/|$)", vector)
                if match:
                    privileges.add(privilege_by_vector[match[1]])
    return {"components": record["components"], "impacts": impacts,
            "conditions": sorted(vectors), "privileges": sorted(privileges)}

def build_number(value: str, pid: str) -> str | None:
    build = value.removeprefix("10.0.")
    branch = BRANCHES[PRODUCTS[pid].split()[2]]
    return build if re.fullmatch(branch + r"\.[1-9][0-9]{0,6}", build) else None


ROLE_REVIEW = ". Verify whether the component or role is installed"
PATCH_ONLY = ". OS fix covered regardless of role presence"


def verified_update(reason: object) -> tuple[str, str] | None:
    """Read only the exact matcher reasons that carry corroborated update evidence."""
    match = re.fullmatch(
        r"(?:Missing|Covered by) (?:monthly|cumulative) security update (KB[0-9]{7}) "
        r"\(fixed build ([0-9]+\.[0-9]+)\)(.*)", str(reason),
    )
    if match and match[3] in ("", ROLE_REVIEW, PATCH_ONLY):
        return match[2], match[1]
    return None


def verified_covered_update(reason: object) -> bool:
    return str(reason).startswith("Covered by ") and verified_update(reason) is not None


WINRE_REVIEW = ". Verify the installed WinRE version separately from the OS build"


def verified_winre_update(reason: object, product: str) -> tuple[str, str] | None:
    match = re.fullmatch(r"WinRE update (KB[0-9]{7}) \(fixed WinRE build ([0-9]+\.[0-9]+)\)"
                         + re.escape(WINRE_REVIEW), str(reason))
    if match and product in WINRE_FIXES.get((match[1], match[2]), ()):
        return match[2], match[1]
    return None


def evaluate_windows(raw: bytes, asset: AssetSoftware, releases: dict[str, tuple[str, str]]) -> Applicability:
    record = json.loads(raw)
    pid = asset.product
    evidence = record["products"].get(pid)
    digest = hashlib.sha256(raw).hexdigest()

    def unknown(reason: str) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", record["cve"], digest, (), reason)

    if record.get("ambiguous_months"):
        return unknown("Verify conflicting MSRC monthly documents for this CVE")

    if (pid not in PRODUCTS or not evidence or evidence.get("names") != [PRODUCTS[pid]]
            or asset.edition not in {"Standard", "Datacenter"} or asset.platform != "x64 LTSC"):
        return unknown("Verify Windows Server product, installation, edition and servicing track")
    installed = build_number(asset.version, pid)
    if not installed or installed not in releases:
        return unknown("Installed build is not a verified LTSC cumulative update")
    pointer = (f"/products/{pid}",)
    fixes = evidence.get("fixes")
    if not isinstance(fixes, list) or not all(isinstance(item, dict) for item in fixes):
        return unknown("Verify MSRC update evidence")
    if evidence.get("statuses") == ["Known Not Affected"] and not fixes:
        return Applicability("NOT_AFFECTED", "UNKNOWN", record["cve"], digest, pointer,
                             "MSRC explicitly lists this product as known not affected")
    if evidence.get("statuses") != ["Known Affected"]:
        return unknown("Verify missing or conflicting MSRC product status")
    components = record.get("components")
    if (not isinstance(components, list) or len(components) != 1
            or not isinstance(components[0], str) or components[0] not in OS_PATCH_TAGS):
        return unknown("Verify component and servicing package against MSRC")
    # Both exact MSRC labels describe a separate track. Never select one of
    # several conventional fixes by order, build number or catalog membership.
    fix = None
    for item in fixes:
        if item.get("SubType") in ("SecurityHotpatchUpdate", "Security Hotpatch Update"):
            continue
        if item.get("SubType") != "Security Update":
            return unknown("Verify the servicing track and separate update requirements")
        if fix is not None and item != fix:
            return unknown("Verify conflicting MSRC security updates for this product")
        fix = item
    if fix is None:
        return unknown("Verify the conventional monthly OS security update with MSRC")
    if not isinstance(fix.get("FixedBuild"), str) or not isinstance(fix.get("Description"), str):
        return unknown("Verify MSRC fixed build and KB")
    target = build_number(fix["FixedBuild"], pid)
    kb = "KB" + fix["Description"]
    if not target or not re.fullmatch(r"KB[0-9]{7}", kb):
        return unknown("MSRC fixed KB or build is invalid for this Windows Server product")
    if fix.get("URL") not in (
        None, "", f"https://catalog.update.microsoft.com/v7/site/Search.aspx?q={kb}",
        f"https://www.catalog.update.microsoft.com/Search.aspx?q={kb}",
        f"https://support.microsoft.com/help/{kb[2:]}",
    ):
        return unknown("Verify the Microsoft source link for the listed security update")
    if pid in WINRE_FIXES.get((kb, target), ()):
        return Applicability(
            "UNKNOWN", "UNKNOWN", record["cve"], digest, pointer,
            f"WinRE update {kb} (fixed WinRE build {target})" + WINRE_REVIEW,
        )
    if target not in releases:
        return unknown("MSRC lists a fix that is not in the verified LTSC OS update history")
    if releases[target][1] != kb:
        return unknown("MSRC fixed KB differs from the verified LTSC OS update history")
    before = releases[installed][0] < releases[target][0]
    if installed != target and (releases[installed][0] == releases[target][0]
                                or before != (int(installed.split(".")[1]) < int(target.split(".")[1]))):
        return unknown("Conflicting LTSC release chronology")
    action = "Missing" if before else "Covered by"
    reason = f"{action} cumulative security update {kb} (fixed build {target})"
    if components[0] not in COMPONENTS:
        if before:
            return Applicability("UNKNOWN", "UNKNOWN", record["cve"], digest, pointer,
                                 reason + ROLE_REVIEW, target)
        reason += PATCH_ONLY
    return Applicability("AFFECTED" if before else "NOT_AFFECTED", "UNKNOWN", record["cve"],
                         digest, pointer, reason, target)
