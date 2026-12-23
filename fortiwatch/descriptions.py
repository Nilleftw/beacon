"""Bounded public advisory descriptions retrieved only after tenant authorization."""

from __future__ import annotations

import hashlib
from datetime import datetime

from sqlalchemy import Connection, select, tuple_

from fortiwatch.db import AdvisoryDescription, FortinetRatingEvidence
from fortiwatch.fortinet_detail import parse_component, parse_vendor_ratings

Description = dict[str, str | float | datetime | None]


def descriptions_for_revisions(
    connection: Connection, keys: set[tuple[str, str, str]],
) -> dict[tuple[str, str, str], Description]:
    if not keys:
        return {}
    if len(keys) > 100:
        raise ValueError("description page exceeds bound")
    rows = connection.execute(select(
        AdvisoryDescription.vendor, AdvisoryDescription.vendor_advisory_id,
        AdvisoryDescription.revision_sha256, AdvisoryDescription.summary,
        AdvisoryDescription.source_url, AdvisoryDescription.content_sha256,
        AdvisoryDescription.fetched_at, AdvisoryDescription.raw_evidence,
    ).where(tuple_(AdvisoryDescription.vendor, AdvisoryDescription.vendor_advisory_id,
                   AdvisoryDescription.revision_sha256).in_(keys))).mappings()
    result: dict[tuple[str, str, str], Description] = {}
    for row in rows:
        key = (row["vendor"], row["vendor_advisory_id"], row["revision_sha256"])
        component = severity = score = None
        if key[0] == "fortinet" and row["source_url"].rsplit("/", 1)[-1] == key[1]:
            component = parse_component(row["raw_evidence"], row["source_url"])
            severity, score = parse_vendor_ratings(row["raw_evidence"], row["source_url"])
        result[key] = {
            "text": row["summary"], "source_url": row["source_url"],
            "sha256": row["content_sha256"], "fetched_at": row["fetched_at"],
            "component": component, "vendor_severity": severity, "cvss_base_score": score,
        }
    return result


def ratings_for_revisions(
    connection: Connection, keys: set[tuple[str, str, str]],
    descriptions: dict[tuple[str, str, str], Description] | None = None,
) -> dict[tuple[str, str, str], Description]:
    """Never expose rating-only evidence as a summary or component."""
    if len(keys) > 100:
        raise ValueError("rating page exceeds bound")
    result = descriptions_for_revisions(connection, keys) if descriptions is None else descriptions.copy()
    missing = keys.difference(result)
    if not missing:
        return result
    evidence = FortinetRatingEvidence
    rows = connection.execute(select(evidence).where(tuple_(
        evidence.vendor, evidence.vendor_advisory_id, evidence.revision_sha256,
    ).in_(missing))).mappings()
    for row in rows:
        key = (row["vendor"], row["vendor_advisory_id"], row["revision_sha256"])
        if key[0] != "fortinet" or row["source_url"] != f"https://fortiguard.fortinet.com/psirt/{key[1]}":
            continue
        severity, score = parse_vendor_ratings(row["raw_evidence"], row["source_url"])
        if (severity is None or score is None
                or hashlib.sha256(row["raw_evidence"]).hexdigest() != row["content_sha256"]):
            continue
        result[key] = {"vendor_severity": severity, "cvss_base_score": score,
                       "reviewed_field": row["field"],
                       "source_url": row["source_url"], "sha256": row["content_sha256"]}
    return result


def complete_vendor_ratings(
    severity: str | None, score: float | None, description: Description | None,
    *, ambiguous_score: bool = False,
) -> tuple[str | None, float | None]:
    """Fill missing fields from the revision-bound PSIRT page if evidence agrees."""
    if not description:
        return severity, score
    html_severity = description.get("vendor_severity")
    html_score = description.get("cvss_base_score")
    field = description.get("reviewed_field")
    if ((field == "severity" and score is None)
            or (field == "cvss_base_score" and severity is None)):
        return severity, score
    if ((severity is not None and html_severity is not None and severity != html_severity)
            or (score is not None and html_score is not None and score != html_score)):
        return severity, score
    return (severity or (html_severity if isinstance(html_severity, str) else None),
            score if score is not None else
            html_score if isinstance(html_score, float) and not ambiguous_score else None)
