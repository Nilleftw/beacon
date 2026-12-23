"""Read explicit Cisco firewall first-fixed tables from immutable CSAF notes."""

from __future__ import annotations

import re
from dataclasses import dataclass

from fortiwatch.cisco_firewall import canonical_firewall_release

# Cisco's CSAF publisher flattens these particular tables to text: two spaces
# between cells, six between rows, and inline newlines in multi-hotfix cells.
_HEADERS = {
    "Cisco Secure Firewall ASA Software Release": "asa",
    "Cisco Secure FTD Software Release": "ftd",
    "Cisco Secure Firewall Threat Defense Software Release": "ftd",
    "Cisco Secure FTD Software Release and Secure FMC Software Release": "ftd",
}
_HEADER = re.compile(
    r" {8,12}(?P<product>" + "|".join(map(re.escape, _HEADERS)) + ")"
    r"(?P<hotfixes>  Affected Hot Fix Release)?  First Fixed Release {10}(?P<rows>.+)"
)
_TRAIN = re.compile(r"([0-9]{1,4}\.[0-9]{1,4})(?: and earlier)?")
_CONTINUATION = re.compile(r"(?:[0-9]+\.[0-9]+\.[0-9]+.*|Hot fix: .+)")
_TABLE_INTRO = (
    "In the following table, the left column lists Cisco software releases.",
    "In the following tables, the left column lists Cisco software releases.",
)
_TABLE_END = (
    *_TABLE_INTRO,
    "Cisco strongly recommends that customers upgrade to the first fixed releases in the preceding tables",
    "The Cisco Product Security Incident Response Team (PSIRT) validates only the affected and fixed release",
    "Cisco Secure Firewall ASA, Secure FMC, and Secure FTD Software",
)


# Accept only Cisco's explicit delegation of First Fixed in this note. A
# general recommendation, a coverage comparison, or a related advisory link
# does not delegate the original advisory's remediation.
_CISCO_ADVISORY_URL = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"
_FIRST_FIXED_REFERENCE = re.compile(
    r"(?:^|\n)Note: The vulnerability that is described in this advisory is fixed in the "
    r"first fixed releases that are listed in the security hardening advisory [^\r\n\[\]]{1,300}"
    r' \["(' + re.escape(_CISCO_ADVISORY_URL) + r'(cisco-sa-[A-Za-z0-9.-]{1,55}))"\]\.'
)


def first_fixed_reference(note: str, references: object, advisory: str) -> str | None:
    matches = list(_FIRST_FIXED_REFERENCE.finditer(note))
    if len(matches) != 1 or not isinstance(references, list):
        return None
    url, target = matches[0].group(1), matches[0].group(2)
    if target.lower() == advisory.lower():
        return None
    if any(isinstance(entry, dict) and entry.get("category") == "external" and entry.get("url") == url
           for entry in references):
        return target
    return None



@dataclass(frozen=True)
class BranchFix:
    version: str
    affected_hotfixes: frozenset[str]


type BranchFixes = dict[tuple[str, str], BranchFix | None]


def _release(os: str, raw: str, train: str) -> str | None:
    if len(raw) > 40:
        return None
    version = canonical_firewall_release(os, raw)
    return version if version and ".".join(version.split(".")[:2]) == train else None


def _table(product: str, body: str, hotfixes: bool) -> BranchFixes:
    rows: BranchFixes = {}
    for raw_row in body.split("      "):
        cells = raw_row.split("  ")
        if len(cells) != (3 if hotfixes else 2) or not (train := _TRAIN.fullmatch(cells[0])):
            # The flattened boundaries are no longer reliable.
            return {}
        key = (product, train[1])
        version = _release(product, cells[-1], train[1])
        values = cells[1].splitlines() if hotfixes and cells[1] != "N/A" else []
        exceptions = [_release(product, value, train[1]) for value in values]
        if (key not in rows and version and None not in exceptions
                and (values or not hotfixes or cells[1] == "N/A")):
            rows[key] = BranchFix(version, frozenset(value for value in exceptions if value))
        else:
            # Migration, platform qualifiers, dated releases and nonstandard
            # hotfix versions must not silently become ordinary branch rules.
            rows[key] = None
            if cells[0].endswith(" and earlier"):
                rows[(product, cells[0])] = None
    return rows


def branch_fixes(fixed_software: str) -> BranchFixes:
    """Parse only known table layouts; caller must also prove exact installed-on scope."""
    lines = fixed_software.splitlines()
    result: BranchFixes = {}
    seen: set[str] = set()
    duplicates: set[str] = set()
    trusted_intro = True
    for i, line in enumerate(lines):
        match = _HEADER.fullmatch(line)
        if not match:
            continue
        product = _HEADERS[match["product"]]
        if product in seen:
            duplicates.add(product)
        seen.add(product)
        before = next((value for value in reversed(lines[:i]) if value.strip()), "")
        if before.startswith(_TABLE_INTRO) or not before:
            trusted_intro = True
        elif not (_HEADER.fullmatch(before) or _CONTINUATION.fullmatch(before)):
            trusted_intro = False
        body = [match["rows"]]
        tail = i + 1
        for next_line in lines[tail:tail + 31]:
            if not _CONTINUATION.fullmatch(next_line):
                break
            tail += 1
            body.append(next_line)
        after = next((value for value in lines[tail:] if value.strip()), "")
        unqualified = trusted_intro and (
            not after or _HEADER.fullmatch(after) or after.strip().startswith(_TABLE_END)
        )
        table = _table(product, "\n".join(body), match["hotfixes"] is not None)
        result.update(table if unqualified else dict.fromkeys(table))
    # Duplicate platform tables leave every visible overlapping OS row
    # ambiguous, including when both cells happen to print the same number.
    return {key: None if key[0] in duplicates else value for key, value in result.items()}
