"""Offline Cisco public CSAF discovery and integrity tests."""

import hashlib
import json
from email.message import Message
from io import BytesIO

import pytest

from fortiwatch.cisco_source import (
    BASE_URL,
    CHANGES_URL,
    INDEX_URL,
    MAX_DOCUMENT_BYTES,
    PROVIDER_URL,
    CiscoChecksumMismatchError,
    CiscoSourceSizeError,
    fetch_cisco,
    parse_changes,
    parse_index,
    parse_provider,
    sync_sample,
    valid_path,
    verify_document,
)

PATH = "2026/cisco-sa-iosxe-tls-dos-tvgldezl.json"
PROVIDER = json.dumps({
    "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
    "distributions": [{"directory_url": BASE_URL}],
    "publisher": {"name": "Cisco PSIRT"},
}).encode()
INDEX = (PATH + "\n").encode()
CHANGES = (PATH + ",2026-11-14T05:47:04Z\n").encode()
DOCUMENT = json.dumps({"document": {"csaf_version": "2.0",
                                    "category": "csaf_security_advisory",
                                    "tracking": {"id": "cisco-sa-iosxe-tls-dos-TVgLDEZL", "status": "final"}},
                       "vulnerabilities": []}).encode()
CHECKSUM = (hashlib.sha512(DOCUMENT).hexdigest().upper() + "  " + PATH.split("/")[1] + "\n").encode()


def fixture_fetch(url):
    return {PROVIDER_URL: PROVIDER, INDEX_URL: INDEX, CHANGES_URL: CHANGES,
            BASE_URL + PATH: DOCUMENT, BASE_URL + PATH + ".sha512": CHECKSUM}[url]


def test_public_discovery_and_exact_hash():
    assert parse_provider(PROVIDER)["publisher"] == "Cisco PSIRT"
    assert parse_index(INDEX) == [PATH]
    assert parse_changes(CHANGES) == {PATH: "2026-11-14T05:47:04Z"}
    assert verify_document(DOCUMENT, CHECKSUM, PATH)["coverage"] == "UNPARSED"


@pytest.mark.parametrize("path", [
    "../secret.json", "2026/../../secret.json", "https://other.example/x.json",
    "2026/cisco-sa-test.json?x=1", "2026/cisco-sa-a..b.json",
])
def test_untrusted_paths_rejected(path):
    with pytest.raises(ValueError):
        valid_path(path)


def test_duplicate_or_inconsistent_discovery_rejected():
    with pytest.raises(ValueError):
        parse_index(INDEX + INDEX)
    with pytest.raises(ValueError):
        parse_changes(CHANGES + CHANGES)


def test_checksum_and_identity_fail_closed():
    with pytest.raises(CiscoChecksumMismatchError):
        verify_document(DOCUMENT + b" ", CHECKSUM, PATH)
    wrong = DOCUMENT.replace(b"TVgLDEZL", b"wrong")
    checksum = (hashlib.sha512(wrong).hexdigest() + "  " + PATH.split("/")[1]).encode()
    with pytest.raises(ValueError):
        verify_document(wrong, checksum, PATH)


def test_sample_archive_is_immutable_and_bad_payload_is_retained(tmp_path):
    first = sync_sample(tmp_path, PATH, fixture_fetch)
    second = sync_sample(tmp_path, PATH, fixture_fetch)
    assert first["new_revision"] is True and second["new_revision"] is False
    assert first["signature_verified"] is False
    assert (tmp_path / "cisco" / PATH[:-5] / f'{first["sha256"]}.json').read_bytes() == DOCUMENT

    def bad_fetch(url):
        return DOCUMENT + b" " if url == BASE_URL + PATH else fixture_fetch(url)

    with pytest.raises(ValueError):
        sync_sample(tmp_path, PATH, bad_fetch)
    assert len(list((tmp_path / "cisco" / "rejected").glob("*.json"))) == 1


def test_checksum_verified_draft_is_preserved_as_rejected_evidence(tmp_path):
    raw = DOCUMENT.replace(b'"final"', b'"draft"')
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {PATH.split('/')[1]}".encode()

    def fetch(url):
        if url == BASE_URL + PATH:
            return raw
        if url == BASE_URL + PATH + ".sha512":
            return checksum
        return fixture_fetch(url)

    with pytest.raises(ValueError, match="published tracking state"):
        sync_sample(tmp_path, PATH, fetch)
    rejected = tmp_path / "cisco" / "rejected" / f"{hashlib.sha256(raw).hexdigest()}.json"
    assert rejected.read_bytes() == raw
    assert rejected.with_suffix(".sha512").read_bytes() == checksum


def test_large_cisco_advisory_passes_download_and_verification(monkeypatch):
    body = DOCUMENT.ljust(2_631_633)

    class Response(BytesIO):
        status = 200
        headers = Message()
        headers["Content-Type"] = "application/json"

        def geturl(self):
            return BASE_URL + PATH

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == BASE_URL + PATH
            assert timeout == 5
            return Response(body)

    monkeypatch.setattr("fortiwatch.cisco_source.urllib.request.build_opener", lambda *_: Opener())
    raw = fetch_cisco(BASE_URL + PATH)
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {PATH.split('/')[1]}".encode()
    assert len(raw) == 2_631_633
    assert verify_document(raw, checksum, PATH)["sha256"] == hashlib.sha256(raw).hexdigest()
    body = DOCUMENT.ljust(MAX_DOCUMENT_BYTES + 1)
    with pytest.raises(CiscoSourceSizeError, match="byte limit"):
        fetch_cisco(BASE_URL + PATH)
    with pytest.raises(CiscoSourceSizeError, match="byte limit"):
        verify_document(body, checksum, PATH)
