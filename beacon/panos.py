"""PAN-OS CNA custom ranges. Hotfix transitions apply within one maintenance line."""

import re


def version(value):
    if isinstance(value, str) and (
        m := re.fullmatch(
            r"(0|[1-9][0-9]?)\.(0|[1-9][0-9]?)\.(0|[1-9][0-9]{0,3})(?:-h([1-9][0-9]{0,3}))?", value
        )
    ):
        return tuple(map(int, m.groups("0")))
    return None


def match(rule, installed):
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
    floors = {}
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


def scores(cna):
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
        if type(score) not in (int, float) or not 0 <= score <= 10:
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
