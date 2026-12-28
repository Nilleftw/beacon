"""Explicit Fortinet historical backfill from published advisory detail links."""

from __future__ import annotations

import re
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from typing import cast
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import Engine

from beacon.advisory_dates import AdvisoryDates, advisory_dates, csaf_dates
from beacon.csaf import ADVISORY_ID, csaf_advisory_id, normalize_csaf
from beacon.cvrf import cvrf_advisory_id, normalize_cvrf
from beacon.fortinet import MAX_BYTES
from beacon.importer import import_advisory_description, import_csaf, import_cvrf
from beacon.source_sync import Fetcher, fetch_official, store_raw
from beacon.vendor_products import tracked

DETAIL_ID = re.compile(rb"<td>IR Number</td>\s*<td>(FG-IR-[0-9]{2}-[0-9]{3,4})</td>")


class _UnavailableCsaf(ValueError):
    """The published primary file cannot supply structured evidence."""


class _DownloadLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.csaf_links: set[str] = set()
        self.cvrf_links: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    if value.startswith("/psirt/csaf/"):
                        self.csaf_links.add(value)
                    elif value.startswith("/psirt/cvrf/"):
                        self.cvrf_links.add(value)


def _parse_download_links(raw: bytes, advisory_id: str) -> _DownloadLinks:
    if not ADVISORY_ID.fullmatch(advisory_id) or len(raw) > MAX_BYTES:
        raise ValueError("invalid historical detail input")
    parser = _DownloadLinks()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    return parser


def published_csaf_link(raw: bytes, advisory_id: str) -> str | None:
    """Resolve the official download link, binding both identifiers to the detail page ID."""
    parser = _parse_download_links(raw, advisory_id)
    if not parser.csaf_links:
        return None
    if len(parser.csaf_links) != 1:
        raise ValueError("ambiguous historical download link")
    parts = urlsplit(parser.csaf_links.pop())
    params = parse_qs(parts.query, strict_parsing=True)
    if (parts.path != f"/psirt/csaf/{advisory_id}" or parts.fragment
        or set(params) != {"csaf_url"} or len(params["csaf_url"]) != 1):
        raise ValueError("invalid historical download link")
    url = params["csaf_url"][0]
    if csaf_advisory_id(url) != advisory_id:
        raise ValueError("historical CSAF identity mismatch")
    return url


def published_cvrf_link(raw: bytes, advisory_id: str) -> str | None:
    links = _parse_download_links(raw, advisory_id).cvrf_links
    if not links:
        return None
    if links != {f"/psirt/cvrf/{advisory_id}"}:
        raise ValueError("invalid or ambiguous historical CVRF link")
    url = f"https://fortiguard.fortinet.com{next(iter(links))}"
    cvrf_advisory_id(url)
    return url


def _capture_csaf(
    archive: Path, advisory_id: str, url: str, fetch: Fetcher,
) -> tuple[bytes, bool, AdvisoryDates]:
    try:
        raw = fetch(url, "csaf")
    except HTTPError as exc:
        if exc.code in (404, 410):
            raise _UnavailableCsaf("historical CSAF download is absent") from exc
        raise
    try:
        normalized = normalize_csaf(raw, url)
    except (ValueError, RecursionError) as exc:
        store_raw(archive, advisory_id, url, raw, "csaf", "PARSE_FAILED")
        raise _UnavailableCsaf("historical CSAF is invalid") from exc
    issues = normalized["issues"]
    store_raw(archive, advisory_id, url, raw, "csaf", "INCOMPLETE",
              len(issues) if isinstance(issues, list) else 0)
    return raw, bool(normalized["entries"]), csaf_dates(
        cast(dict[str, object], normalized["tracking"]), allow_naive=True,
    )


def _capture_cvrf(
    archive: Path, advisory_id: str, url: str, fetch: Fetcher,
) -> tuple[bytes, bool, AdvisoryDates]:
    raw = fetch(url, "cvrf")
    try:
        normalized = normalize_cvrf(raw, url)
    except (ValueError, RecursionError):
        store_raw(archive, advisory_id, url, raw, "cvrf", "PARSE_FAILED")
        raise
    store_raw(archive, advisory_id, url, raw, "cvrf", "INCOMPLETE", len(normalized.issues))
    return raw, bool(normalized.vulnerabilities), advisory_dates(
        normalized.initial_release_date, normalized.current_release_date, allow_naive=True,
    )


def _before_window(dates: AdvisoryDates, cutoff: date | None) -> bool:
    # Missing or contradictory tracking dates do not prove an advisory is old.
    return (cutoff is not None and dates.published is not None and dates.updated is not None
            and dates.published < cutoff and dates.updated < cutoff)


def backfill_historical(
    engine: Engine, archive: Path, advisory_ids: list[str], fetch: Fetcher = fetch_official,
    *, reconcile: bool = False, cutoff: date | None = None,
) -> dict[str, object]:
    """Archive a bounded batch, optionally accepting confirmed newer revisions."""
    if (not 1 <= len(advisory_ids) <= 50 or len(set(advisory_ids)) != len(advisory_ids)
        or not all(ADVISORY_ID.fullmatch(advisory_id) for advisory_id in advisory_ids)):
        raise ValueError("provide 1–50 distinct Fortinet advisory IDs")
    items: list[dict[str, object]] = []
    failures: list[dict[str, object]] = []
    for advisory_id in advisory_ids:
        detail_url = f"https://fortiguard.fortinet.com/psirt/{advisory_id}"
        stage = "DETAIL"
        try:
            detail = fetch(detail_url, "detail")
            identity_matches = DETAIL_ID.findall(detail) == [advisory_id.encode("ascii")]
            store_raw(archive, advisory_id, detail_url, detail, "detail",
                      "CAPTURED" if identity_matches else "PARSE_FAILED")
            if not identity_matches:
                raise ValueError("historical detail identity is missing or ambiguous")
            csaf_url = published_csaf_link(detail, advisory_id)
            usable = False
            dates = AdvisoryDates(None, None)
            unavailable_csaf = False
            if csaf_url is not None:
                stage = "CSAF"
                try:
                    raw, usable, dates = _capture_csaf(archive, advisory_id, csaf_url, fetch)
                except _UnavailableCsaf:
                    unavailable_csaf = True
            if usable and csaf_url is not None:
                with engine.begin() as conn:
                    already_tracked = tracked(conn, "fortinet", advisory_id)
                if _before_window(dates, cutoff) and not already_tracked:
                    items.append({"advisory_id": advisory_id, "status": "OUTSIDE_HISTORY_WINDOW"})
                    continue
                stage = "IMPORT"
                result = import_csaf(engine, raw, csaf_url, missing_only=not reconcile, reconcile=reconcile)
                source_format = "CSAF"
            else:
                stage = "CVRF"
                cvrf_url = published_cvrf_link(detail, advisory_id)
                if cvrf_url is None:
                    if unavailable_csaf:
                        stage = "CSAF"
                        raise _UnavailableCsaf("historical CSAF unavailable and no CVRF link published")
                    status = "NO_CSAF_LINK" if csaf_url is None else "NO_VULNERABILITY_ENTRIES"
                    items.append({"advisory_id": advisory_id, "status": status})
                    continue
                raw, usable, dates = _capture_cvrf(archive, advisory_id, cvrf_url, fetch)
                if usable:
                    with engine.begin() as conn:
                        already_tracked = tracked(conn, "fortinet", advisory_id)
                    if _before_window(dates, cutoff) and not already_tracked:
                        items.append({"advisory_id": advisory_id, "status": "OUTSIDE_HISTORY_WINDOW"})
                        continue
                    stage = "IMPORT"
                    result = import_cvrf(engine, raw, cvrf_url, reconcile=reconcile)
                source_format = "CVRF"
            if not usable:
                items.append({"advisory_id": advisory_id, "status": "NO_VULNERABILITY_ENTRIES"})
                continue
            status = ("PRODUCT_EXCLUDED" if result.get("product_excluded") else
                      str(result.get("retained_reason") or (
                          "IMPORTED" if result["new_revision"] else "ALREADY_PRESENT")))
            if status in {"IMPORTED", "ALREADY_PRESENT"}:
                try:
                    import_advisory_description(engine, advisory_id, str(result["content_sha256"]),
                                                detail, detail_url)
                except (ValueError, RecursionError):
                    # The archived detail page can still supply usable download links.
                    pass
            items.append({"advisory_id": advisory_id, "status": status,
                          "source_format": source_format,
                          "observed_sha256": result["content_sha256"]})
        except (OSError, ValueError, RecursionError) as exc:
            failures.append({"advisory_id": advisory_id, "stage": stage, "type": type(exc).__name__})
            if isinstance(exc, HTTPError) and (exc.code == 429 or (
                exc.code == 503 and exc.headers is not None and exc.headers.get("Retry-After")
            )):
                break
    return {
        "coverage": "EXPLICIT_HISTORICAL_IDS_ONLY",
        "requested": len(advisory_ids), "attempted": len(items) + len(failures),
        "items": items, "failures": failures,
    }
