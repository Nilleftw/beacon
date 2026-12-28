"""PAN-OS CNA custom ranges. Hotfix transitions apply within one maintenance line."""

import re
from typing import Any


def version(value: object) -> tuple[int, int, int, int] | None:
    if isinstance(value, str) and (
        m := re.fullmatch(
            r"(0|[1-9][0-9]?)\.(0|[1-9][0-9]?)\.(0|[1-9][0-9]{0,3})(?:-h([1-9][0-9]{0,3}))?", value
        )
    ):
        return (int(m[1]), int(m[2]), int(m[3]), int(m[4] or 0))
    return None


def match(rule: dict[str, Any], installed: str) -> tuple[str, str | None] | None:
    actual, start = version(installed), version(rule.get("version"))
    unknown = ("unknown", None)
    if not actual or not start:
        return unknown
    if actual[:2] != start[:2]:
        return None
    status = rule.get("status")
    if (
        rule.keys() - {"version", "versionType", "changes", "status", "lessThan"}
        or rule.get("versionType", "custom") != "custom"
    ):
        return unknown
    if "lessThan" not in rule and "changes" not in rule:
        return (
            (status, None)
            if actual == start and status in ("affected", "unaffected")
            else None
            if actual != start
            else unknown
        )
    end = version(rule.get("lessThan"))
    changes = rule.get("changes")
    if (
        status != "affected"
        or not end
        or end[:2] != start[:2]
        or end <= start
        or not isinstance(changes, list)
    ):
        return unknown
    floors: dict[tuple[int, ...], tuple[tuple[int, int, int, int], str]] = {}
    for change in changes:
        if not isinstance(change, dict) or change.get("status") != "unaffected":
            return unknown
        at = version(change.get("at"))
        if not at or not start < at <= end or at[:3] in floors:
            return unknown
        floors[at[:3]] = (at, change["at"])
    if end[:3] not in floors or floors[end[:3]][0] != end:
        return unknown
    if actual < start or actual[:3] > end[:3]:
        return None
    floor = floors.get(actual[:3])
    # Older records omit backports, even within explicit affected ranges.
    if actual[3] and not floor:
        return unknown
    if floor and actual >= floor[0]:
        return "unaffected", None
    return "affected", floor[1] if floor else None


def scores(cna: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for i, metric in enumerate(cna.get("metrics", [])):
        data = metric.get("cvssV4_0") if isinstance(metric, dict) else None
        if not isinstance(data, dict) or data.get("version") != "4.0":
            continue
        vector = data.get("vectorString")
        if not isinstance(vector, str) or not vector.startswith("CVSS:4.0/"):
            continue
        fields = vector.split("/")[1:]
        if any(f.count(":") != 1 for f in fields):
            continue
        parts = dict(f.split(":") for f in fields)
        if len(parts) != len(fields) or not set("AV AC AT PR UI VC VI VA SC SI SA".split()) <= parts.keys():
            continue
        threat = parts.get("E", "X")
        if threat not in ("X", "A", "P", "U"):
            continue
        env = any(
            parts.get(k, "X") != "X" for k in "CR IR AR MAV MAC MAT MPR MUI MVC MVI MVA MSC MSI MSA".split()
        )
        kind = "CVSS-B" + ("T" if threat != "X" else "") + ("E" if env else "")
        score = data.get("baseScore")
        if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 10:
            continue
        grade = data.get("baseSeverity")
        if grade not in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
            grade = None
        result.append(
            dict(
                kind=kind,
                score=score,
                severity=grade,
                vector=vector,
                scenarios=metric.get("scenarios", []),
                source=f"/containers/cna/metrics/{i}/cvssV4_0",
            )
        )
    return result
