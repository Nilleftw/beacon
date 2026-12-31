"""Experimental, CNA-only CVE List evidence. Never infer exposure or fix compatibility."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from beacon import junos_space, junos_version, mikrotik, panos, ubiquiti
from beacon.fortinet import PRODUCTS, no_duplicate_keys
from beacon.matching import Applicability, AssetSoftware
from beacon.software_identity import inventory_product

SOURCE_PREFIX = "https://www.cve.org/CVERecord?id="
MAX_RECORD = 8_000_000
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
VENDOR_ALIASES = {
    "fortinet": "fortinet",
    "cisco": "cisco",
    "juniper networks": "juniper",
    "juniper networks, inc.": "juniper",
    "palo alto networks": "palo_alto",
    "ubiquiti inc": "ubiquiti",
    "ubiquiti": "ubiquiti",
    "mikrotik": "mikrotik",
    "netgate": "netgate",
    "extreme networks": "extreme",
    "clavister": "clavister",
    "hewlett packard enterprise (hpe)": "hpe",
    "hewlett packard enterprise": "hpe",
    "hpe": "hpe",
}
VENDORS = tuple(sorted(set(VENDOR_ALIASES.values())))
CISCO_PRODUCTS = {
    "ios": "ios",
    "cisco ios software": "ios",
    "ios xe": "ios_xe",
    "cisco ios xe software": "ios_xe",
    "cisco secure firewall adaptive security appliance (asa) software": "asa",
    "cisco adaptive security appliance (asa) software": "asa",
    "cisco firepower threat defense software": "ftd",
    "cisco secure firewall threat defense (ftd) software": "ftd",
    "cisco identity services engine software": "ise",
    "cisco wireless lan controller (wlc) software": "aireos",
}
FORTINET_PRODUCTS = {name.casefold(): (product, platform) for name, (product, platform) in PRODUCTS.items()}
NUMERIC = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}")
EXACT_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.()_+/-]{0,95}")
QUALIFIERS = ("platforms", "modules", "programFiles", "programRoutines")
STATUSES = {"affected", "unaffected", "unknown"}
CVE_MATCHER_REVISION = "cvelist-experiment-v4"


def assessment_revision(vendor: str, product: str) -> str:
    """Change only assessments whose exact product now requires scope review."""
    if vendor == "ubiquiti" and inventory_product(vendor, product) in ubiquiti.REVIEW_REQUIRED:
        return CVE_MATCHER_REVISION + ":ubiquiti-scope-review-v1"
    if vendor == "juniper" and inventory_product(vendor, product) == "junos space":
        return CVE_MATCHER_REVISION + ":junos-space-base-v1"
    return CVE_MATCHER_REVISION


def is_cvelist(url: object) -> bool:
    return (
        isinstance(url, str)
        and url.startswith(SOURCE_PREFIX)
        and CVE_ID.fullmatch(url[len(SOURCE_PREFIX) :]) is not None
    )


def _text(value: object, limit: int = 4000) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid CVE timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("CVE timestamp requires a timezone")
    return parsed


@dataclass(frozen=True)
class Record:
    cve: str
    digest: str
    state: str
    published: datetime
    updated: datetime
    cna: dict[str, Any]

    @property
    def url(self) -> str:
        return SOURCE_PREFIX + self.cve


def parse(raw: bytes, url: str | None = None) -> Record:
    if len(raw) > MAX_RECORD:
        raise ValueError("CVE record outside byte limit")
    doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    if (
        not isinstance(doc, dict)
        or doc.get("dataType") != "CVE_RECORD"
        or doc.get("dataVersion") not in {"5.0", "5.1", "5.1.1", "5.2", "5.2.0"}
    ):
        raise ValueError("unsupported CVE Record version")
    meta = doc.get("cveMetadata")
    if not isinstance(meta, dict):
        raise ValueError("missing CVE metadata")
    cve, state = meta.get("cveId"), meta.get("state")
    if not isinstance(cve, str) or not CVE_ID.fullmatch(cve) or state not in {"PUBLISHED", "REJECTED"}:
        raise ValueError("invalid CVE identity or state")
    if url is not None and url != SOURCE_PREFIX + cve:
        raise ValueError("CVE identity does not match source URL")
    updated = _timestamp(meta.get("dateUpdated"))
    published = _timestamp(meta.get("datePublished") or meta.get("dateReserved") or meta.get("dateUpdated"))
    containers = doc.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    if not isinstance(cna, dict):
        raise ValueError("missing CNA container")
    if state == "PUBLISHED" and not isinstance(cna.get("affected"), list):
        raise ValueError("missing CNA affected array")
    return Record(cve, hashlib.sha256(raw).hexdigest(), state, published, updated, cna)


def _identity(item: dict[str, Any]) -> tuple[str, str, str | None] | None:
    v, p = item.get("vendor"), item.get("product")
    if not isinstance(v, str) or not isinstance(p, str) or not 1 <= len(p.strip()) <= 80:
        return None
    vendor = VENDOR_ALIASES.get(v.strip().casefold())
    if not vendor or p.strip().casefold() in {"n/a", "unknown", "*", "unspecified"}:
        return None
    label = p.strip().casefold()
    if vendor == "fortinet":
        product, platform = FORTINET_PRODUCTS.get(label, (inventory_product(vendor, label), None))
    else:
        product, platform = (
            (CISCO_PRODUCTS.get(label, inventory_product(vendor, label)) if vendor == "cisco"
             else inventory_product(vendor, label)),
            None,
        )
    if vendor == "mikrotik" and label not in mikrotik.PRODUCT_ALIASES:
        return None
    return vendor, product, platform


def scoped_rows(record: Record, vendor: str) -> list[tuple[int, dict[str, Any], str, str | None]]:
    rows = []
    for index, item in enumerate(record.cna.get("affected", [])):
        if not isinstance(item, dict):
            continue
        identity = _identity(item)
        if identity and identity[0] == vendor:
            rows.append((index, item, identity[1], identity[2]))
    return rows


def products(record: Record) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for vendor in VENDORS:
        ids = {identity for _, _, identity, _ in scoped_rows(record, vendor)}
        if ids:
            result[vendor] = ids
    return result


def numeric(value: object) -> tuple[int, ...] | None:
    return tuple(map(int, value.split("."))) if isinstance(value, str) and NUMERIC.fullmatch(value) else None


def _range(rule: dict[str, Any], version: str) -> tuple[str, str | None] | None:
    """Return a proven matching status and optionally an explicit numeric status transition."""
    start = rule.get("version")
    status = rule.get("status")
    if not isinstance(start, str) or status not in STATUSES:
        return None
    inclusive = "lessThanOrEqual" in rule
    exclusive = "lessThan" in rule
    if not inclusive and not exclusive:
        if rule.get("changes"):
            return ("unknown", None)
        if (
            start == version
            and EXACT_VERSION.fullmatch(start)
            and start.casefold() not in {"unknown", "all", "n/a"}
        ):
            return (status, None)
        return None
    if inclusive and exclusive or rule.get("versionType") != "semver":
        # Unsupported comparator: do not infer an exclusion.
        return ("unknown", None)
    actual = numeric(version)
    lower = numeric(start) if start != "0" else (0, 0, 0)
    end = rule.get("lessThanOrEqual" if inclusive else "lessThan")
    upper = numeric(end)
    if exclusive and isinstance(end, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.\*", end):
        major, minor = map(int, end.split(".")[:2])
        upper = (major, minor + 1, 0)
    if not (actual is not None and lower is not None and (upper is not None or exclusive and end == "*")):
        return ("unknown", None)
    if upper is not None and (lower > upper or exclusive and lower == upper):
        return ("unknown", None)
    if actual < lower or upper is not None and (actual > upper if inclusive else actual >= upper):
        return None
    changes = rule.get("changes", [])
    if not isinstance(changes, list):
        return ("unknown", None)
    parsed = []
    for change in changes:
        at = numeric(change.get("at")) if isinstance(change, dict) else None
        new = change.get("status") if isinstance(change, dict) else None
        if at is None or new not in STATUSES or at < lower or upper is not None and at > upper:
            return ("unknown", None)
        parsed.append((at, new))
    if len({at for at, _ in parsed}) != len(parsed):
        return ("unknown", None)
    fixed = None
    for at, new in sorted(parsed):
        if at <= actual:
            status = new
        elif status == "affected" and new == "unaffected" and at[:2] == actual[:2]:
            fixed = ".".join(map(str, at))
            break
    return status, fixed


def _fortinet_solution(
    record: Record, row: dict[str, Any], installed: str, *, future_only: bool = True
) -> str | None:
    actual = numeric(installed)
    product = row.get("product")
    if actual is None or not isinstance(product, str):
        return None
    candidates = set()
    for solution in record.cna.get("solutions", []):
        if not isinstance(solution, dict) or solution.get("lang") != "en":
            continue
        for line in _text(solution.get("value"), 40_000).splitlines():
            match = re.fullmatch(
                r"Upgrade to " + re.escape(product) + r" version ([0-9]+\.[0-9]+\.[0-9]+) or above\.?",
                line.strip(),
                re.I,
            )
            if match:
                target = numeric(match[1])
                if target is not None and target[:2] == actual[:2] and (not future_only or target > actual):
                    candidates.add(match[1])
    return next(iter(candidates)) if len(candidates) == 1 else None


def evaluate(record: Record, vendor: str, software: AssetSoftware) -> Applicability:
    def verdict(
        state: str, reason: str, pointers: list[str] | None = None, fixed: str | None = None
    ) -> Applicability:
        from typing import cast

        from beacon.matching import MatchState

        return Applicability(
            cast(MatchState, state),
            "UNKNOWN",
            record.cve,
            record.digest,
            tuple(pointers or []),
            reason,
            fixed,
        )

    if record.state != "PUBLISHED":
        return verdict("UNKNOWN", "CVE record rejected; historical evaluation withdrawn")
    product = inventory_product(vendor, software.product)
    if vendor in {"hpe", "netgate"}:
        return verdict("UNKNOWN", "Historical CVE List record is not authoritative vendor evidence")
    if vendor == "mikrotik":
        if (product != "routeros" or software.platform or software.edition
                or not mikrotik.authoritative(record.cna, record.cve)):
            return verdict("UNKNOWN", "RouterOS CNA scope not verified against vendor evidence")
        matches = [(index, mikrotik.evaluate_row(row, software.version))
                   for index, row, identity, _ in scoped_rows(record, vendor) if identity == product]
        if not matches or any(result is None for _, result in matches):
            return verdict("UNKNOWN", "RouterOS version evidence requires review")
        confirmed = [(i, result) for i, result in matches if result is not None]
        states = {result[0] for _, result in confirmed}
        if len(states) != 1:
            return verdict("UNKNOWN", "RouterOS conflicting version evidence")
        fixes = {result[1] for _, result in confirmed}
        return verdict("AFFECTED" if states == {"affected"} else "NOT_AFFECTED",
                       "RouterOS CNA version scope corroborated by vendor security advisory",
                       [f"/containers/cna/affected/{i}{result[2]}" for i, result in confirmed],
                       next(iter(fixes)) if states == {"affected"} and len(fixes) == 1 else None)
    if vendor == "ubiquiti" and product in ubiquiti.REVIEW_REQUIRED:
        return verdict("UNKNOWN", "Ubiquiti product version and advisory scope require review")
    if vendor == "juniper" and product == "junos space":
        space_result = (junos_space.evaluate(record.cve, record.cna, software.version)
                  if not software.platform and not software.edition else None)
        if space_result is None:
            return verdict("UNKNOWN", "Junos Space CNA evidence or installed release requires review")
        state, pointer, space_fixed = space_result
        return verdict(state, "Reviewed Junos Space CNA base-platform version scope", [pointer], space_fixed)
    junos = vendor == "juniper" and product in {"junos os", "junos os evolved"}
    compare = (junos_version.match if junos else panos.match
               if (vendor, product) == ("palo_alto", "pan-os") else _range)
    if junos and (junos_version.hardware_qualified(record.cna)
                  or (product == "junos os" and software.version.endswith("-EVO"))):
        return verdict("UNKNOWN", "Junos platform or software qualifier requires review")
    statuses: list[tuple[str, str, str | None]] = []
    unresolved = False
    for index, row, identity, platform in scoped_rows(record, vendor):
        if identity != product:
            continue
        if vendor == "ubiquiti":
            applies = ubiquiti.cna_scope(str(row["product"]), software.product, software.model)
            if applies is False:
                continue
            if applies is None:
                unresolved = True
                continue
        pointer = f"/containers/cna/affected/{index}"
        if (
            platform
            and (software.platform or "").casefold() != platform
            or any(row.get(k) for k in QUALIFIERS)
        ):
            # A broad OS/hardware/feature label cannot be assumed to match inventory.
            unresolved = True
            continue
        versions = row.get("versions", [])
        if not isinstance(versions, list):
            unresolved = True
            continue
        matched = False
        for n, rule in enumerate(versions):
            if not isinstance(rule, dict):
                unresolved = True
                continue
            status_pointer = f"{pointer}/versions/{n}"
            result = compare(rule, software.version)
            if vendor == "ubiquiti" and len(versions) == 1 and row.get("defaultStatus") == "unaffected":
                # CNA explicit simple semver interval and default. Do not infer
                # a fix from a malformed, qualified or multi-range record.
                upper = numeric(rule.get("lessThan"))
                actual = numeric(software.version)
                if (rule.get("versionType") == "semver" and rule.get("version") == "0"
                        and rule.get("status") == "affected" and upper is not None
                        and upper > (0, 0, 0) and actual is not None
                        and not rule.get("changes") and "lessThanOrEqual" not in rule):
                    if actual < upper:
                        result = ("affected", rule["lessThan"])
                    else:
                        result = ("unaffected", None)
                        status_pointer = pointer + "/defaultStatus"
            if result is None:
                continue
            matched = True
            state, fixed = result
            if junos and junos_version.future_fix(record.cna):
                fixed = None
            if state == "unknown":
                unresolved = True
                continue
            source_fixed = (
                _fortinet_solution(record, row, software.version)
                if vendor == "fortinet" and state == "affected"
                else None
            )
            if source_fixed and fixed and source_fixed != fixed:
                fixed = None
            else:
                fixed = fixed or source_fixed
            statuses.append((state, status_pointer, fixed))
        if not matched and junos and junos_version.explicit_default(row, software.version):
            statuses.append(("unaffected", pointer + "/defaultStatus", None))
            matched = True
        if not matched and vendor == "fortinet" and row.get("defaultStatus") == "unaffected":
            # Accept a published branch-specific patch floor only when the
            # actual numeric version is at or above that exact floor.
            floor = _fortinet_solution(record, row, software.version, future_only=False)
            actual, target = numeric(software.version), numeric(floor)
            if (
                actual is not None
                and target is not None
                and actual >= target
                and versions
                and all(
                    isinstance(rule, dict) and _range(rule, software.version) is None for rule in versions
                )
            ):
                statuses.append(("unaffected", pointer + "/defaultStatus", None))
                matched = True
        if not matched:
            # Even a CNA defaultStatus=unaffected is not proof of model/firmware
            # compatibility or a patch. Deliberately keep missing ranges unknown
            # for this experimental source-only comparison.
            unresolved = True
    distinct = {state for state, _, _ in statuses}
    if unresolved or len(distinct) != 1:
        return verdict(
            "UNKNOWN",
            "CVE List has missing, qualified or conflicting version evidence",
            [p for _, p, _ in statuses],
        )
    status = distinct.pop()
    pointers = [p for _, p, _ in statuses]
    fixes = {value for _, _, value in statuses}
    fixed = next(iter(fixes)) if status == "affected" and len(fixes) == 1 else None
    if fixed:
        for _, row, identity, platform in scoped_rows(record, vendor):
            if identity != product:
                continue
            if (vendor == "ubiquiti" and
                    ubiquiti.cna_scope(str(row["product"]), software.product, software.model) is False):
                continue
            for rule in row.get("versions", []):
                if not isinstance(rule, dict):
                    fixed = None
                    break
                result = compare(rule, fixed)
                if result and result[0] != "unaffected":
                    fixed = None
                    break
            if fixed is None:
                break
    return verdict(
        status.upper().replace("UNAFFECTED", "NOT_AFFECTED"),
        "CVE List CNA explicit software version status",
        pointers,
        fixed,
    )


def _general_scenario(scenarios: object) -> bool:
    """The CNA GENERAL label is a global rating, not a deployment-specific scenario."""
    return scenarios == [] or (
        isinstance(scenarios, list) and bool(scenarios)
        and all(isinstance(item, dict) and isinstance(item.get("value"), str)
                and item["value"].strip().casefold() == "general" for item in scenarios)
    )


def _general_rating(cna: dict[str, Any], v4: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Select a uniquely supported general CNA rating without mixing score kinds."""
    ratings = []
    for metric in v4:
        if (metric["kind"] in {"CVSS-B", "CVSS-BT"} and metric["severity"]
                and _general_scenario(metric["scenarios"])):
            ratings.append({
                "cvss_version": "4.0", "kind": metric["kind"], "severity": metric["severity"],
                "score": metric["score"], "vector": metric["vector"], "source_pointer": metric["source"],
            })
    for index, metric in enumerate(cna.get("metrics", [])):
        if not isinstance(metric, dict) or not _general_scenario(metric.get("scenarios", [])):
            continue
        cvss = metric.get("cvssV3_1")
        if not isinstance(cvss, dict):
            continue
        grade, score = cvss.get("baseSeverity"), cvss.get("baseScore")
        if (cvss.get("version") == "3.1" and grade in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
                and isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10):
            ratings.append({
                "cvss_version": "3.1", "kind": "CVSS-B", "severity": grade, "score": float(score),
                "vector": _text(cvss.get("vectorString"), 512),
                "source_pointer": f"/containers/cna/metrics/{index}/cvssV3_1",
            })
    # A CNA may deliberately publish both CVSS 3.1 and 4.0 for the same
    # vulnerability. They are different scoring systems, not conflicting
    # evidence. Prefer an unambiguous general rating in the newer version.
    # Conflicting ratings within the preferred version remain ambiguous;
    # never fall back to an older version to hide that conflict.
    preferred = [r for r in ratings if r["cvss_version"] == "4.0"] or ratings
    keys = {(r["kind"], r["severity"], r["score"], r["vector"]) for r in preferred}
    return preferred[0] if len(keys) == 1 else None


def _scenario_rating(cna: dict[str, Any], v4: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Highest explicit CNA scenario score, never a deployment or global rating.

    Require every published v4 rating to be interpretable. A conflicting or
    malformed general rating must not be hidden by choosing a scenario instead.
    Keep the original metric pointer and scenario records; the raw revision and
    full metric evidence remain unchanged.
    """
    originals = [m for m in cna.get("metrics", []) if isinstance(m, dict)]
    if any(_general_scenario(m.get("scenarios", []))
           and ("cvssV4_0" in m or "cvssV3_1" in m) for m in originals):
        return None
    if not v4 or len(v4) != sum("cvssV4_0" in m for m in originals):
        return None
    # FIRST v4 metric domains. Environmental scores are intentionally outside
    # the supported display kinds; optional supplemental metrics do not score.
    domains = {
        "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
        "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
        "E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
        "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
        "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
        "S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH",
        "U": ("X", "Clear", "Green", "Amber", "Red"),
    }
    by_scenario: dict[tuple[str, str], tuple[Any, ...]] = {}
    by_vector: dict[str, float] = {}
    for metric in v4:
        scenarios = metric["scenarios"]
        score = metric["score"]
        grade = ("NONE" if score == 0 else "LOW" if score < 4 else "MEDIUM" if score < 7
                 else "HIGH" if score < 9 else "CRITICAL")
        if (metric["kind"] not in {"CVSS-B", "CVSS-BT"} or metric["severity"] != grade
                or round(score, 1) != score
                or not isinstance(scenarios, list) or not scenarios):
            return None
        vector = dict(f.split(":") for f in metric["vector"].split("/")[1:])
        if any(k not in domains or v not in domains[k]
               or (isinstance(domains[k], str) and len(v) != 1) for k, v in vector.items()):
            return None
        # Identical scoring metrics cannot support conflicting numeric values.
        scoring_vector = "/".join(f"{k}:{v}" for k, v in sorted(vector.items())
                                  if k not in {"S", "AU", "R", "V", "RE", "U"} and v != "X")
        if scoring_vector in by_vector and by_vector[scoring_vector] != score:
            return None
        by_vector[scoring_vector] = score
        key = (metric["kind"], grade, score, scoring_vector)
        for scenario in scenarios:
            if (not isinstance(scenario, dict) or not isinstance(scenario.get("value"), str)
                    or not scenario["value"].strip() or scenario["value"].strip().casefold() == "general"
                    or not isinstance(scenario.get("lang"), str) or not scenario["lang"].strip()):
                return None
            name = (scenario["lang"].casefold(), " ".join(scenario["value"].split()).casefold())
            if name in by_scenario and by_scenario[name] != key:
                return None
            by_scenario[name] = key
    selected = min(v4, key=lambda m: (-m["score"], m["kind"], m["vector"], m["source"]))
    return {
        "cvss_version": "4.0", "kind": selected["kind"], "severity": selected["severity"],
        "score": selected["score"], "vector": selected["vector"], "source_pointer": selected["source"],
        "scope": "scenario", "scenario_count": len(v4), "scenarios": selected["scenarios"],
    }


# Common CWE names as documented by MITRE. Keep the CNA's original problem
# description for other types, rather than trying to infer an attack or impact.
CWE_SHORT_NAMES = {
    "CWE-78": "OS command injection",
    "CWE-79": "Cross-site scripting",
    "CWE-89": "SQL injection",
}
DESCRIPTION_PROBLEMS = (
    "command injection", "local privilege escalation", "improper access control",
    "improper certificate validation", "unverified password change", "misconfiguration",
    "server-side request forgery", "cross-site scripting", "heap-based buffer overflow",
)


def _problem_name(cna: dict[str, Any]) -> str | None:
    problems: dict[str, str] = {}
    types = cna.get("problemTypes")
    if not isinstance(types, list):
        return None
    for problem in types[:128]:
        if not isinstance(problem, dict) or not isinstance(problem.get("descriptions"), list):
            continue
        for item in problem["descriptions"][:64]:
            if not isinstance(item, dict) or item.get("lang") != "en":
                continue
            description = _text(item.get("description"), 160)
            cwe = _text(item.get("cweId"), 20).upper()
            described_cwe = re.match(r"^CWE-[0-9]+", description, re.I)
            if cwe and described_cwe and described_cwe[0].upper() != cwe:
                return None
            name = CWE_SHORT_NAMES.get(cwe) or re.sub(r"^CWE-[0-9]+[ :\-]*", "", description, flags=re.I)
            name = " ".join(name.split())
            if not name or name.casefold() in {"n/a", "other", "unknown", "not specified"}:
                continue
            problems.setdefault(name.casefold(), name)
    return next(iter(problems.values())) if len(problems) == 1 else None


def _bounded_title(value: str, limit: int = 180) -> str:
    value = " ".join(value.split())
    if len(value) <= limit:
        return value
    shortened = value[:limit - 1].rsplit(" ", 1)[0].strip()
    return (shortened or value[:limit - 1]) + "…"


def _display_title(record: Record, labels: list[str], description: str | None) -> tuple[str, str]:
    title = _text(record.cna.get("title"), 253)
    if title:
        return title, "cna_title"
    if record.state != "PUBLISHED":
        return record.cve, "cve_id"
    # The scoped products are the CNA's actual affected-product labels.
    product = ", ".join(labels)
    if len(product) > 110 or len(labels) > 3:
        product = f"{labels[0]} and {len(labels) - 1} other products" if len(labels) > 1 else labels[0]
    problem = _problem_name(record.cna)
    if problem and product:
        return _bounded_title(f"{product}: {problem}"), "cna_problem_type"
    if description:
        first = re.split(r"(?<=[.!?])\s+|\n\s*\n", description, maxsplit=1)[0]
        explicit = [name for name in DESCRIPTION_PROBLEMS
                    if re.search(r"\b" + re.escape(name) + r"\b", first, re.I)]
        if len(explicit) == 1 and product:
            return _bounded_title(f"{product}: {explicit[0]}"), "cna_description"
        # A plain excerpt is preferable to an invented classification.
        if first.strip():
            return _bounded_title(first), "cna_description"
    return record.cve, "cve_id"


def _vendor_references(cna: dict[str, Any], vendor: str) -> list[dict[str, str]]:
    """Only show known, direct Ubiquiti community release links from the CNA."""
    if vendor != "ubiquiti":
        return []
    result = []
    seen = set()
    refs = cna.get("references")
    if not isinstance(refs, list):
        return []
    for ref in refs[:256]:
        url = ref.get("url") if isinstance(ref, dict) else None
        if not isinstance(url, str) or url in seen:
            continue
        match = re.fullmatch(
            r"https://(?:community|uisp\.community)\.ui\.com/releases/([A-Za-z0-9._-]{1,160})/"
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}/?", url,
        )
        if not match:
            continue
        bulletin = re.fullmatch(r"Security-Advisory-Bulletin-([0-9]+)(?:-\1)?", match[1], re.I)
        label = f"Security Advisory Bulletin {bulletin[1]}" if bulletin else "Ubiquiti release notes"
        result.append({"label": label, "url": url})
        seen.add(url)
        if len(result) == 8:
            break
    return result


def _explicitly_unaffected(row: dict[str, Any]) -> bool:
    """Presentation only: exclude solely unaffected products, not unknowns.

    A CNA 'affected' array contains status declarations, including explicit
    non-impact. Keep all rows for evaluation, import selection and details.
    """
    versions = row.get("versions")
    if row.get("defaultStatus") != "unaffected" or not isinstance(versions, list) or not versions:
        return False
    return all(
        isinstance(v, dict) and v.get("status") == "unaffected"
        and isinstance(v.get("version"), str) and bool(v["version"].strip())
        and isinstance(v.get("changes", []), list)
        and all(isinstance(change, dict) and change.get("status") == "unaffected"
                for change in v.get("changes", []))
        for v in versions
    )


def metadata(record: Record, vendor: str) -> dict[str, Any]:
    rows = scoped_rows(record, vendor)
    summary = next(
        (
            _text(d.get("value"))
            for d in record.cna.get("descriptions", [])
            if isinstance(d, dict) and d.get("lang") == "en" and _text(d.get("value"))
        ),
        None,
    )
    description = summary
    metrics = panos.scores(record.cna)
    if metrics:
        lines = []
        for metric in metrics:
            scenarios = (
                " ".join(_text(x.get("value")) for x in metric["scenarios"] if isinstance(x, dict))
                if isinstance(metric["scenarios"], list)
                else ""
            )
            lines.append(
                f"CNA CVSS 4.0 {metric['kind']} {metric['score']} "
                f"{metric['severity'] or 'severity unavailable'} ({metric['source']}) {scenarios}"
            )
        summary = "\n\n".join([summary or "", *lines]).strip()
    labels = sorted({str(row["product"]) for _, row, _, _ in rows if not _explicitly_unaffected(row)})
    title, title_source = _display_title(record, labels, description)
    groups = []
    omitted = False
    for _, row, _, _ in rows:
        versions = []
        for v in row.get("versions", []) if isinstance(row.get("versions"), list) else []:
            if not isinstance(v, dict):
                continue
            start = _text(v.get("version"), 100)
            upper = _text(v.get("lessThan"), 100)
            inclusive = _text(v.get("lessThanOrEqual"), 100)
            if start:
                description = start + (
                    " to < " + upper if upper else " through " + inclusive if inclusive else ""
                )
                description += " (" + (_text(v.get("status"), 20) or "unknown") + ")"
                changes = v.get("changes")
                if isinstance(changes, list):
                    for transition in changes[:64]:
                        if isinstance(transition, dict):
                            description += (
                                "; at "
                                + _text(transition.get("at"), 100)
                                + ": "
                                + _text(transition.get("status"), 20)
                            )
                    omitted |= len(changes) > 64
                versions.append(description)
        conditions = []
        for key in QUALIFIERS:
            values = row.get(key)
            if values:
                conditions.append(key + ": " + _text(str(values), 600))
        if row.get("defaultStatus"):
            conditions.append("Default status: " + _text(row.get("defaultStatus"), 20))
        if versions or conditions:
            groups.append({"product": row["product"], "versions": versions[:160], "conditions": conditions})
        omitted |= len(versions) > 160
    omitted |= len(groups) > 64
    rating = (_general_rating(record.cna, metrics) or _scenario_rating(record.cna, metrics)
              if record.state == "PUBLISHED" else None)
    grade = rating["severity"] if rating else None
    score = (rating["score"] if rating and rating["kind"] == "CVSS-B"
             and rating.get("scope") != "scenario" else None)
    return {
        "title": title,
        "advisory_title_source": title_source,
        "cvelist_vendor_references": _vendor_references(record.cna, vendor),
        "cves": [record.cve],
        "affected_products": labels,
        "affected_version_groups": groups[:64],
        "cvelist_evidence_truncated": omitted,
        "vendor_summary": summary,
        "cvelist_cvss_v4": metrics,
        "advisory_severity": grade,
        "advisory_cvss_base_score": score,
        "advisory_cvss_rating": rating,
        "source_incomplete": (record.state != "PUBLISHED" or not rows or vendor in {"hpe", "netgate"}
                              or (vendor == "mikrotik"
                                  and not mikrotik.authoritative(record.cna, record.cve))),
        "source_format": "CVE_LIST",
    }
