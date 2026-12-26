"""Exact, bounded Fortinet CSAF vulnerability reference summaries."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import cast

from fortiwatch.fortinet import advisory_url

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")

MAX_DESCRIPTIONS = 10
MAX_IMPACTS = 5


def reference_descriptions(
    entries: list[dict[str, object]], advisory_id: str,
    indices: set[int] | None = None,
) -> list[dict[str, str | None]]:
    """Select only exact official references from requested vulnerability entries."""
    result: list[dict[str, str | None]] = []
    seen: set[tuple[str | None, str]] = set()
    requested = sorted(indices) if indices is not None else range(len(entries))
    for index in requested:
        if not 0 <= index < len(entries):
            continue
        entry = entries[index]
        refs = entry.get("references")
        if not isinstance(refs, list) or len(refs) > 100:
            continue
        cve = entry.get("cve")
        cve = cve if isinstance(cve, str) and CVE_PATTERN.fullmatch(cve) else None
        for ref_index, ref in enumerate(refs):
            if not isinstance(ref, dict):
                continue
            url, summary = ref.get("url"), ref.get("summary")
            if not isinstance(url, str) or not isinstance(summary, str):
                continue
            try:
                if (not url.startswith("https://fortiguard.fortinet.com/psirt/")
                    or advisory_url(url) != advisory_id):
                    continue
            except ValueError:
                continue
            text = " ".join(summary.split())
            if not 20 <= len(text) <= 4_000 or "\x00" in text:
                continue
            key = (cve, text)
            if key in seen:
                continue
            seen.add(key)
            result.append({"cve": cve, "text": text,
                           "source_url": url,
                           "source_pointer": f"/vulnerabilities/{index}/references/{ref_index}"})
            if len(result) >= MAX_DESCRIPTIONS:
                return result
    return result


def csaf_note_summary(entries: list[dict[str, object]]) -> str | None:
    """Use vendor Summary notes only when they describe all listed entries consistently."""
    if not 1 <= len(entries) <= 100:
        return None
    summaries: set[str] = set()
    for entry in entries:
        notes = entry.get("notes")
        if not isinstance(notes, list) or not 1 <= len(notes) <= 100:
            return None
        values: set[str] = set()
        for note in notes:
            if not isinstance(note, dict) or note.get("category") != "summary":
                continue
            raw = note.get("text")
            if not isinstance(raw, str) or not 1 <= len(raw) <= 4_000:
                continue
            text = " ".join(raw.split())
            if text and text.isprintable():
                values.add(text)
        if len(values) != 1:
            return None
        summaries.update(values)
        if len(summaries) > 1:
            return None
    return next(iter(summaries))


def matched_firmware_scopes(
    entries: list[dict[str, object]], product: str, state: str, pointers: list[str],
) -> list[str]:
    """Describe only parsed Fortinet rules selected by the current assessment."""
    status = {"AFFECTED": "known_affected", "NOT_AFFECTED": "known_not_affected"}.get(state)
    if status is None or not pointers:
        return []
    wanted = set(pointers)
    scopes: list[str] = []

    def version(bound: object) -> str:
        if not isinstance(bound, dict):
            return ""
        parts = [bound.get(key) for key in ("major", "minor", "patch")]
        if not all(type(part) is int and 0 <= part <= 9999 for part in parts):
            return ""
        return ".".join(map(str, parts))

    for entry in entries:
        rules = entry.get("rules")
        if not isinstance(rules, list):
            continue
        for rule in rules:
            if (not isinstance(rule, dict) or rule.get("pointer") not in wanted
                or rule.get("product") != product or rule.get("source_status") != status
                or rule.get("syntax_status") != "PARSED_SYNTAX"):
                continue
            kind = rule.get("kind")
            lower, upper = version(rule.get("lower")), version(rule.get("upper"))
            scope = ""
            if kind == "EXACT_VERSION" and lower:
                scope = lower
            elif kind == "INCLUSIVE_RANGE" and lower and upper:
                scope = lower if lower == upper else f"{lower}–{upper}"
            elif kind == "ALL_VERSIONS_IN_BRANCH":
                branch = rule.get("branch")
                if (isinstance(branch, (list, tuple)) and len(branch) == 2
                    and all(type(part) is int and 0 <= part <= 9999 for part in branch)):
                    scope = f"{branch[0]}.{branch[1]} (all versions)"
            if scope and scope not in scopes:
                scopes.append(scope)
                if len(scopes) >= 5:
                    return scopes
    return scopes


def matched_impacts(entries: list[dict[str, object]], indices: set[int]) -> list[str]:
    """Read bounded impact labels only from exact affected vulnerability entries."""
    result: list[str] = []
    for index in sorted(indices):
        if not 0 <= index < len(entries):
            continue
        threats = entries[index].get("threats")
        if not isinstance(threats, list) or len(threats) > 100:
            continue
        for threat in threats:
            if not isinstance(threat, dict) or threat.get("category") != "impact":
                continue
            detail = threat.get("details")
            if not isinstance(detail, str):
                continue
            detail = " ".join(detail.split())
            if 3 <= len(detail) <= 200 and "\x00" not in detail and detail not in result:
                result.append(detail)
                if len(result) >= MAX_IMPACTS:
                    return result
    return result


def advisory_facts(entries: list[dict[str, object]]) -> dict[str, object]:
    """Summarize bounded, source-attributed CSAF fields for display only."""
    components: set[str] = set()
    conditions: set[str] = set()
    fixes: set[str] = set()
    vectors = {"N": "Network access", "A": "Adjacent access", "L": "Local access", "P": "Physical access"}
    privileges = {
        "N": "No privileges required", "L": "Low privileges required", "H": "High privileges required",
    }
    for entry in entries[:100]:
        notes = entry.get("notes")
        for note in notes[:100] if isinstance(notes, list) else []:
            if not isinstance(note, dict) or note.get("title") not in ("Component", "Affected component"):
                continue
            value = note.get("text")
            if isinstance(value, str) and 1 <= len(value) <= 120 and value.isprintable():
                components.add(value.strip())
        scores = entry.get("scores")
        for score in scores[:100] if isinstance(scores, list) else []:
            value = score.get("cvss_v3") if isinstance(score, dict) else None
            vector = value.get("vectorString") if isinstance(value, dict) else None
            if not isinstance(vector, str) or not re.fullmatch(r"CVSS:3\.[01](?:/[A-Z]+:[A-Z])+", vector):
                continue
            fields = dict(segment.split(":") for segment in vector.split("/")[1:])
            if fields.get("AV") in vectors and fields.get("PR") in privileges:
                interaction = (" / User interaction required" if fields.get("UI") == "R" else "")
                conditions.add(vectors[fields["AV"]] + " / " + privileges[fields["PR"]] + interaction)
        remedies = entry.get("remediations")
        for remedy in remedies[:100] if isinstance(remedies, list) else []:
            if not isinstance(remedy, dict) or not isinstance(remedy.get("details"), str):
                continue
            if not remedy["details"].strip() or len(remedy["details"]) > 4_000:
                continue
            if remedy.get("category") == "workaround":
                fixes.add("workaround")
            if remedy.get("category") != "vendor_fix":
                continue
            for line in remedy["details"].splitlines()[:100]:
                if re.search(r"\bupgrade to upcoming\b", line, re.IGNORECASE):
                    fixes.add("planned")
                elif re.fullmatch(
                    r"(?:[^:]+:\s*)?Upgrade to \d+\.\d+\.\d+(?: or above)?", line.strip(), re.IGNORECASE,
                ):
                    fixes.add("fixed")
    guidance = ("Fixed and planned releases listed" if {"fixed", "planned"} <= fixes
                else "Fixed release listed" if "fixed" in fixes
                else "Planned release listed" if "planned" in fixes
                else None)
    if "workaround" in fixes:
        guidance = (guidance + " / " if guidance else "") + "Workaround documented"
    return {"components": sorted(components - {""})[:5], "conditions": sorted(conditions)[:5],
            "impacts": matched_impacts(entries, set(range(min(100, len(entries))))), "guidance": guidance}



def short_matched_description(row: Mapping[str, object], cve: str) -> str | None:
    """Complete short CVE-bound source statement or uniquely scoped impact; never infer or truncate."""
    refs = cast(list[dict[str, object]], row.get("source_descriptions", []))
    statements = {str(ref["text"]) for ref in refs if ref.get("cve") == cve
                  and isinstance(ref.get("text"), str) and 20 <= len(str(ref["text"])) <= 240
                  and str(ref["text"]).isprintable()}
    description = None
    if len(statements) == 1:
        description = next(iter(statements))
    elif not statements and row.get("matched_cves") == [cve]:
        impacts = {value for value in cast(list[object], row.get("matched_impacts", []))
                   if isinstance(value, str) and 3 <= len(value) <= 140 and value.isprintable()}
        if len(impacts) == 1:
            description = next(iter(impacts))
    title = row.get("advisory_title")
    if description and isinstance(title, str) and description.casefold().rstrip(".") in title.casefold():
        return None  # The title already says this; don't repeat it.
    return description
