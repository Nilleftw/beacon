"""Synthetic, offline FortiManager read-only adapter checks."""

import json
from email.message import Message

import pytest

from fortiwatch.fortimanager_inventory import (
    fetch_device_list,
    parse_device_list,
    probe_device_list,
    read_request,
    validate_origin,
)


def response(devices, code=0):
    return json.dumps({"id": 1, "result": [{"url": "/dvmdb/device",
                                           "status": {"code": code, "message": "OK"},
                                           "data": devices}]}).encode()


def test_request_is_fixed_read_only_json_rpc():
    assert json.loads(read_request()) == {
        "method": "get", "params": [{"option": ["extra info"],
                                      "url": "/dvmdb/device"}], "id": 1,
    }


def test_normalization_never_claims_version_or_changes_assets():
    raw = response([{"name": "synthetic-fw", "sn": "FGT-SYNTHETIC-01",
                     "os_type": "fos", "os_ver": "7.4", "mr": 9, "patch": 2,
                     "extra info": {"adom": "root"}}])
    result = parse_device_list(raw)
    assert result["asset_changes"] == 0
    assert result["observations"] == [{
        "source_serial": "FGT-SYNTHETIC-01", "source_name": "synthetic-fw",
        "source_os_type": "fos", "source_version_fields": {
            "os_ver": "7.4", "mr": 9, "patch": 2,
        }, "source_adom": "root", "evidence_pointer": "/result/0/data/0",
        "version_status": "UNKNOWN",
    }]
    assert result["issues"] == []


def test_duplicate_or_missing_serial_stays_unlinkable():
    raw = response([{"name": "first", "sn": "FGT-SYNTHETIC-01"},
                    {"name": "second", "sn": "FGT-SYNTHETIC-01"},
                    {"name": "third"}])
    result = parse_device_list(raw)
    assert [item["source_serial"] for item in result["observations"]] == [
        "FGT-SYNTHETIC-01", None, None,
    ]
    assert len(result["issues"]) == 2


def test_numeric_source_fields_are_preserved_without_product_mapping():
    result = parse_device_list(response([{"name": "synthetic-fw", "sn": "FGT-SYNTHETIC-02",
                                          "os_type": 0, "os_ver": 7, "mr": 4,
                                          "patch": 9, "build": 2702}]))
    item = result["observations"][0]
    assert item["source_os_type"] == 0
    assert item["source_version_fields"] == {
        "os_ver": 7, "mr": 4, "patch": 9, "build": 2702,
    }
    assert item["version_status"] == "UNKNOWN"
    assert item["source_adom"] is None


def test_untrusted_adom_is_not_used_for_customer_scope():
    result = parse_device_list(response([{"name": "synthetic-fw", "sn": "FGT-SYNTHETIC-03",
                                          "extra info": {"adom": "../other"}}]))
    assert result["observations"][0]["source_adom"] is None
    assert any("unsupported ADOM" in issue for issue in result["issues"])
    assert result["asset_changes"] == 0


@pytest.mark.parametrize("raw", [
    response([], code=-3),
    b'{"id":2,"result":[]}',
    b'{"id":1,"result":[{"url":"/dvmdb/device","status":{"code":0},"data":{}}]}',
    b'{"id":1,"id":1}',
])
def test_unexpected_or_failed_response_rejected(raw):
    with pytest.raises(ValueError):
        parse_device_list(raw)


def test_origin_and_probe_do_not_require_real_credentials():
    assert validate_origin("https://fmg.example.test") == "https://fmg.example.test"
    with pytest.raises(ValueError):
        validate_origin("http://fmg.example.test")
    with pytest.raises(ValueError):
        validate_origin("https://fmg.example.test/path")
    result = probe_device_list("https://fmg.example.test", "synthetic-key",
                               lambda origin, key: response([]))
    assert result["observations"] == []


def test_transport_uses_only_fixed_read_request_and_bearer_header(monkeypatch):
    raw = response([])
    url = "https://fmg.example.test/jsonrpc"

    class FakeResponse:
        status = 200
        headers = Message()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def geturl(self):
            return url

        def read(self, _size):
            result = self.remaining
            self.remaining = b""
            return result

        remaining = raw

    FakeResponse.headers.add_header("Content-Type", "application/json")

    class FakeOpener:
        def open(self, request, timeout):
            assert timeout == 5
            assert request.full_url == url
            assert request.get_method() == "POST"
            assert request.data == read_request()
            assert request.get_header("Authorization") == "Bearer " + "s" * 16
            return FakeResponse()

    monkeypatch.setattr("fortiwatch.fortimanager_inventory.urllib.request.build_opener",
                        lambda *_args: FakeOpener())
    assert fetch_device_list("https://fmg.example.test", "s" * 16) == raw
