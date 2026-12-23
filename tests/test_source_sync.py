"""Offline transport-boundary and revision-archive tests."""

import json
import socket
from http.client import HTTPResponse
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from fortiwatch.csaf import discover_csaf
from fortiwatch.source_sync import RSS_URL, fetch_official, store_raw, sync_current

ROOT = Path(__file__).resolve().parents[1]
FEED = (ROOT / "tests/fixtures/live-source/ir.xml").read_bytes()
CSAF = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
FIRST = discover_csaf(FEED)[0]


def test_current_feed_order_is_preserved():
    assert FIRST[0] == "FG-IR-26-247"


def test_repeated_sync_is_idempotent_and_preserves_raw_bytes(tmp_path):
    def fixture_fetch(url, kind):
        assert (url, kind) in {(RSS_URL, "rss"), (FIRST[2], "csaf")}
        return FEED if kind == "rss" else CSAF

    first = sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    second = sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    assert first["discovered"] == 50
    assert first["attempted"] == 1
    assert first["failures"] == second["failures"] == []
    assert first["syntax_survey"] == second["syntax_survey"] == {
        "vulnerability_entries": 5,
        "advisories_without_vulnerability_entries": [],
        "parsed_product_status_ids": {
            "fortianalyzer": 7, "fortianalyzer_cloud": 7,
            "fortimanager": 7, "fortimanager_cloud": 7,
        },
        "unresolved_product_status_ids_by_reason": {
            "FortiSASE release mapping to installed versions is unverified": 4,
            "future release marker; availability and installed applicability unverified": 4,
        },
    }
    assert first["archived"][0]["new_revision"] is True
    assert second["archived"][0]["new_revision"] is False
    digest = first["archived"][0]["sha256"]
    payload = tmp_path / "csaf" / FIRST[0] / f"{digest}.json"
    assert payload.read_bytes() == CSAF
    metadata = json.loads((payload.parent / f"{digest}.meta.json").read_text())
    assert metadata["source_url"] == FIRST[2]
    assert metadata["first_parse_status"] == "INCOMPLETE"
    assert len(list(payload.parent.glob("*.json"))) == 2


def test_changed_source_creates_new_immutable_revision(tmp_path):
    first_digest, created = store_raw(tmp_path, FIRST[0], FIRST[2], CSAF, "csaf", "INCOMPLETE")
    changed = json.loads(CSAF)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-25T00:00:00"
    changed_raw = json.dumps(changed).encode()
    second_digest, created_again = store_raw(
        tmp_path, FIRST[0], FIRST[2], changed_raw, "csaf", "INCOMPLETE"
    )
    assert created and created_again and first_digest != second_digest
    assert (tmp_path / "csaf" / FIRST[0] / f"{first_digest}.json").read_bytes() == CSAF
    assert (tmp_path / "csaf" / FIRST[0] / f"{second_digest}.json").read_bytes() == changed_raw


def test_empty_vulnerability_array_is_reported_as_incomplete_evidence(tmp_path):
    document = json.loads(CSAF)
    document["vulnerabilities"] = []
    raw = json.dumps(document).encode()
    result = sync_current(tmp_path, limit=1, fetch=lambda _url, kind: FEED if kind == "rss" else raw)
    assert result["failures"] == []
    assert result["syntax_survey"] == {
        "vulnerability_entries": 0,
        "advisories_without_vulnerability_entries": [FIRST[0]],
        "parsed_product_status_ids": {},
        "unresolved_product_status_ids_by_reason": {},
    }
    digest = result["archived"][0]["sha256"]
    meta = json.loads((tmp_path / "csaf" / FIRST[0] / f"{digest}.meta.json").read_text())
    assert meta["issues"] == 1


def test_parse_failure_keeps_raw_evidence_and_reports_failure(tmp_path):
    bad = b'{"document": {"tracking": {"id": "FG-IR-26-247"}}}'

    def fixture_fetch(url, kind):
        return FEED if kind == "rss" else bad

    result = sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    assert result["archived"] == []
    assert result["failures"] == [{"advisory_id": FIRST[0], "stage": "PARSE", "type": "ValueError"}]
    payloads = list((tmp_path / "csaf" / FIRST[0]).glob("*.json"))
    assert any(path.read_bytes() == bad for path in payloads)


def test_draft_revision_is_archived_as_failure_without_replacing_last_good(tmp_path):
    published = sync_current(tmp_path, limit=1,
                             fetch=lambda _url, kind: FEED if kind == "rss" else CSAF)
    draft = json.loads(CSAF)
    draft["document"]["tracking"]["status"] = "draft"
    draft_raw = json.dumps(draft).encode()
    rejected = sync_current(tmp_path, limit=1,
                            fetch=lambda _url, kind: FEED if kind == "rss" else draft_raw)
    assert rejected["archived"] == []
    assert rejected["failures"] == [{"advisory_id": FIRST[0], "stage": "PARSE", "type": "ValueError"}]
    good_digest = published["archived"][0]["sha256"]
    archive = tmp_path / "csaf" / FIRST[0]
    assert (archive / f"{good_digest}.json").read_bytes() == CSAF
    assert any(path.read_bytes() == draft_raw for path in archive.glob("*.json"))


def test_malformed_feed_is_archived_before_error(tmp_path):
    broken = b"<rss><channel>"
    with pytest.raises(ValueError, match="invalid current RSS"):
        sync_current(tmp_path, limit=1, fetch=lambda *_: broken)
    assert any(path.read_bytes() == broken for path in (tmp_path / "rss" / "rss").glob("*.xml"))


def test_fetch_failure_is_reported_without_unsafe_claim(tmp_path):
    attempts = 0

    def fixture_fetch(url, kind):
        nonlocal attempts
        if kind == "rss":
            return FEED
        attempts += 1
        raise TimeoutError("synthetic")

    result = sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    assert result["failures"][0]["stage"] == "FETCH"
    assert result["coverage"] == "CURRENT_RSS_ONLY"
    assert result["archived"] == []
    assert attempts == 2


def test_one_transient_csaf_timeout_is_retried(tmp_path):
    attempts = 0

    def fixture_fetch(url, kind):
        nonlocal attempts
        if kind == "rss":
            return FEED
        attempts += 1
        if attempts == 1:
            raise TimeoutError("synthetic transient timeout")
        return CSAF

    result = sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    assert attempts == 2
    assert result["failures"] == []
    assert result["archived"][0]["advisory_id"] == FIRST[0]


def test_transient_rss_dns_failure_is_retried(tmp_path):
    attempts = 0

    def fixture_fetch(_url, kind):
        nonlocal attempts
        if kind == "csaf":
            return CSAF
        attempts += 1
        if attempts == 1:
            raise URLError(socket.gaierror(socket.EAI_AGAIN, "synthetic temporary DNS failure"))
        return FEED

    assert sync_current(tmp_path, limit=1, fetch=fixture_fetch)["failures"] == []
    assert attempts == 2


@pytest.mark.parametrize("error", ["permanent-dns", "rate-limited", "invalid-response"])
def test_does_not_retry_permanent_or_rate_limited_source_requests(tmp_path, error):
    attempts = 0

    def fixture_fetch(url, _kind):
        nonlocal attempts
        attempts += 1
        if error == "permanent-dns":
            raise URLError(socket.gaierror(socket.EAI_NONAME, "synthetic missing host"))
        if error == "rate-limited":
            raise HTTPError(url, 429, "synthetic rate limit", {}, None)
        raise ValueError("synthetic invalid response")

    with pytest.raises((OSError, ValueError)):
        sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    assert attempts == 1


@pytest.mark.parametrize("framing", ["content-length", "chunked"])
def test_truncated_transport_is_retried_and_never_archived(tmp_path, monkeypatch, framing):
    class MemorySocket:
        def makefile(self, _mode):
            if framing == "content-length":
                return BytesIO(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(CSAF) + 1}\r\n\r\n".encode() + CSAF
                )
            return BytesIO(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n" + f"{len(CSAF) + 1:x}\r\n".encode() + CSAF
            )

    class MemoryOpener:
        calls = 0

        def open(self, request, timeout):
            assert timeout == 5
            self.calls += 1
            response = HTTPResponse(MemorySocket())
            response.begin()
            response.url = request.full_url
            return response

    opener = MemoryOpener()
    monkeypatch.setattr("fortiwatch.source_sync.urllib.request.build_opener", lambda *_: opener)

    def fixture_fetch(url, kind):
        return FEED if kind == "rss" else fetch_official(url, kind)

    result = sync_current(tmp_path, limit=1, fetch=fixture_fetch)
    assert opener.calls == 2
    assert result["failures"] == [{"advisory_id": FIRST[0], "stage": "FETCH", "type": "ConnectionError"}]
    assert result["archived"] == []
    assert not (tmp_path / "csaf").exists()


@pytest.mark.parametrize("limit", [0, -1, 51])
def test_item_limit_is_bounded(tmp_path, limit):
    with pytest.raises(ValueError, match="limit"):
        sync_current(tmp_path, limit, fetch=lambda *_: FEED)


@pytest.mark.parametrize(
    ("url", "kind"),
    [
        ("https://evil.example/fortiguard/rss/ir.xml", "rss"),
        ("http://filestore.fortinet.com/fortiguard/rss/ir.xml", "rss"),
        ("https://filestore.fortinet.com/fortiguard/psirt/not-csaf.json", "csaf"),
        (RSS_URL, "other"),
    ],
)
def test_fetch_rejects_unexpected_destination_before_network(url, kind):
    with pytest.raises(ValueError):
        fetch_official(url, kind)


def test_archive_rejects_mismatched_identity(tmp_path):
    with pytest.raises(ValueError, match="identity"):
        store_raw(tmp_path, "FG-IR-99-999", FIRST[2], CSAF, "csaf", "INCOMPLETE")
    assert not list(Path(tmp_path).rglob("*.json"))


def test_current_worker_can_prioritize_valid_pubdates_without_dropping_undated_items(tmp_path):
    from xml.etree import ElementTree

    root = ElementTree.fromstring(FEED)
    channel = root.find("channel")
    assert channel is not None
    items = channel.findall("item")
    for item in items[4:]:
        channel.remove(item)
    for item, value in zip(items[:4], (
        "Tue, 10 Nov 2026 10:00:00 +0000", "not a date",
        "Wed, 11 Nov 2026 10:00:00 +0000", "Wed, 11 Nov 2026 10:00:00 +0000",
    ), strict=True):
        field = item.find("pubDate")
        assert field is not None
        field.text = value
    feed = ElementTree.tostring(root)
    vendor = discover_csaf(feed)
    calls = []

    def fetch(url, kind):
        if kind == "rss":
            return feed
        calls.append(url)
        raise HTTPError(url, 404, "fixture", None, None)

    report = sync_current(tmp_path, limit=4, fetch=fetch, newest_first=True)
    assert calls == [vendor[i][2] for i in (2, 1, 3, 0)]
    assert report["attempted"] == 4
