from beacon.source_health import (
    _diagnostics,
    source_error_category,
    source_failure_details,
)


def test_diagnostics_limit_and_allowlist_source_identifiers():
    records = [
        {"path": "2026/cisco-sa-synthetic.json", "type": "CiscoChecksumMismatchError",
         "message": "private password"},
        {"path": "https://example.test/secret?token=private", "type": "URLError"},
        {"path": "2026/cisco-../secret.json", "type": "Unexpected private exception text"},
        *[{"path": "2026/cisco-test.json", "type": "HTTPError"}] * 40,
    ]
    failures = source_failure_details("CISCO_IOS_XE", records)
    assert len(failures) == 10
    assert failures[:3] == [
        {"category": "CHECKSUM_MISMATCH", "advisory_id": "cisco-sa-synthetic"},
        {"category": "NETWORK_REQUEST"},
        {"category": "UNKNOWN"},
    ]
    assert "private" not in repr(failures)
    assert source_failure_details("FORTINET_HISTORY", [
        {"advisory_id": "FG-IR-26-1234", "error_type": "HTTPError"},
    ]) == [{"category": "HTTP_RESPONSE", "advisory_id": "FG-IR-26-1234"}]


def test_diagnostics_never_send_arbitrary_stored_classes_or_paths():
    assert _diagnostics("CISCO_IOS_XE", {
        "failure_details": [
            {"category": "secret", "advisory_id": "cisco-test"},
            {"category": "CHECKSUM_MISMATCH", "advisory_id": "password=secret"},
        ],
        "retry_interval_seconds": 1800,
    }) == {"failure_details": [{"category": "CHECKSUM_MISMATCH"}], "retry_interval_seconds": 1800}
    assert _diagnostics("FORTINET_HISTORY", {"failure_details": [{"category": "NETWORK_REQUEST"}],
                                            "automatic_retry": True}) == {
        "failure_details": [{"category": "NETWORK_REQUEST"}], "automatic_retry": True,
    }
    assert _diagnostics("FORTINET_HISTORY", {"retry_interval_seconds": 1800}) == {}
    assert _diagnostics("CISCO_IOS_XE", {}, "arbitrary private error text") == {
        "failure_details": [{"category": "UNKNOWN"}],
    }
    assert source_error_category("HTTPStatusError") == "HTTP_RESPONSE"
    assert source_error_category(None) == "UNKNOWN"
