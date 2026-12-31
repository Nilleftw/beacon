"""Actual HTTPS protocol fixtures model the NetBox v4.7.8 REST shape, not live NetBox."""

from __future__ import annotations

import copy
import json
import socket
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from beacon import netbox_client as nb

TOKEN = "nbt_test.key0123456789secret"
LEGACY = "a" * 40
STAMP = "2026-12-29T12:00:00+00:00"
ETAG = f'W/"{STAMP}"'


def record(pk=1):
    return {
        "id": pk,
        "name": f"unit-{pk}",
        "tenant": {"id": 5, "name": "Synthetic"},
        "site": {"id": 2, "name": "Lab"},
        "device_type": {"id": 3, "model": "FG-80F", "manufacturer": {"id": 4, "name": "Fortinet"}},
        "platform": {"id": 6, "name": "FortiOS"},
        "custom_fields": {"firmware": "7.4.10", "unrelated": "keep"},
        "last_updated": STAMP,
        "status": {"value": "active", "label": "Active"},
    }


@pytest.fixture
def https_server(tmp_path, monkeypatch):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=netbox.test",
            "-addext",
            "subjectAltName=DNS:netbox.test",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    state = {
        "rows": [record(1), record(2), record(3)],
        "requests": [],
        "sni": [],
        "mode": "",
        "field": {
            "name": "firmware",
            "type": {"value": "text"},
            "object_types": ["dcim.device"],
            "status": {"value": "active"},
        },
        "version": "4.7.8",
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def respond(self, obj, status=200, etag=None, extra=None):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            if etag:
                self.send_header("ETag", etag)
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            state["requests"].append(("GET", self.path, self.headers["Authorization"], self.headers["Host"]))
            path = urlsplit(self.path)
            mode = state["mode"]
            if mode == "redirect":
                return self.respond({}, 302, extra={"Location": "https://evil.test"})
            if mode == "forbidden":
                return self.respond({"detail": TOKEN}, 403)
            if mode == "drip":
                body = b'{"netbox-version":"4.7.8"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                for byte in body:
                    try:
                        self.wfile.write(bytes([byte]))
                    except OSError:
                        break
                    time.sleep(0.06)
                return
            if mode == "huge":
                return self.respond({"data": "x" * 10000})
            if path.path == "/api/status/":
                return self.respond({"netbox-version": state["version"]})
            if path.path == "/api/extras/custom-fields/":
                return self.respond({"count": 1, "next": None, "results": [state["field"]]})
            if path.path == "/api/dcim/devices/":
                params = {name: values[0] for name, values in parse_qs(path.query).items()}
                offset = int(params["offset"])
                end = offset + int(params["limit"])
                next_page = None
                if end < len(state["rows"]):
                    next_page = (
                        f"https://{self.headers['Host']}{path.path}?{urlencode({**params, 'offset': end})}"
                    )
                if mode == "next_evil":
                    next_page = next_page.replace("netbox.test", "evil.test")
                if mode == "duplicate" and offset:
                    data = [state["rows"][0]]
                else:
                    data = state["rows"][offset:end]
                return self.respond({"count": len(state["rows"]), "next": next_page, "results": data})
            row = state["rows"][int(path.path.split("/")[-2]) - 1]
            return self.respond(row, etag=f'W/"{row["last_updated"]}"' if mode != "missing_etag" else None)

        def do_PATCH(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["requests"].append(("PATCH", self.path, self.headers["If-Match"], body))
            row = state["rows"][int(self.path.split("/")[-2]) - 1]
            if state["mode"] == "readonly":
                return self.respond({"detail": TOKEN}, 403)
            if state["mode"] == "race":
                row["last_updated"] = "2026-12-29T12:00:02+00:00"
            if self.headers["If-Match"] != f'W/"{row["last_updated"]}"':
                return self.respond({}, 412)
            row["custom_fields"].update(body["custom_fields"])
            row["last_updated"] = "2026-12-29T12:00:01+00:00"
            if state["mode"] == "uncertain":
                return self.respond({}, 502)
            return self.respond(row, etag=f'W/"{row["last_updated"]}"')

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_servername_callback(lambda sock, name, ctx: state["sni"].append(name))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # Test-only resolver override. Production resolver denies loopback even from DNS.
    monkeypatch.setattr(nb, "_resolve", lambda *_: "127.0.0.1")
    monkeypatch.setattr(nb, "PAGE_SIZE", 2)
    origin = f"https://netbox.test:{server.server_port}"
    yield state, origin, str(cert)
    server.shutdown()
    server.server_close()
    thread.join()


def test_https_identity_pagination_and_firmware_patch(https_server, monkeypatch):
    state, origin, cert = https_server
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    # Use real TLS, certificate chain + hostname and Host/SNI, no ambient proxy.
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    assert client.get_status() == "4.7.8"
    client.get_custom_field()
    rows = client.list_devices()
    assert [row.id for row in rows] == [1, 2, 3]
    assert rows[0].manufacturer == "Fortinet"
    assert rows[0].firmware == "7.4.10"
    assert rows[0].etag is None
    expected = client.get_device(1)
    updated = client.patch_firmware(1, expected=expected, firmware="7.4.13")
    assert updated.firmware == "7.4.13"
    assert state["rows"][0]["custom_fields"]["unrelated"] == "keep"
    assert state["requests"][-1] == (
        "PATCH",
        "/api/dcim/devices/1/",
        ETAG,
        {"custom_fields": {"firmware": "7.4.13"}},
    )
    assert set(state["sni"]) == {"netbox.test"}
    assert all(
        r[2] == "Bearer " + TOKEN and r[3] == urlsplit(origin).netloc
        for r in state["requests"]
        if r[0] == "GET"
    )


def test_private_ca_and_hostname_required(https_server):
    state, origin, cert = https_server
    with pytest.raises(nb.NetBoxError, match="unavailable"):
        nb.NetBoxClient(origin, TOKEN, "firmware").get_status()
    with pytest.raises(nb.NetBoxError, match="unavailable"):
        nb.NetBoxClient(
            origin.replace("netbox.test", "wrong.test"), TOKEN, "firmware", ca_file=cert
        ).get_status()
    assert not state["requests"]


@pytest.mark.parametrize(
    "mode,code",
    [
        ("readonly", "permission_denied"),
        ("race", "stale_device"),
        ("uncertain", "write_unconfirmed"),
    ],
)
def test_conditional_patch_failures(https_server, mode, code):
    state, origin, cert = https_server
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    expected = client.get_device(1)
    state["mode"] = mode
    with pytest.raises(nb.NetBoxError, match=code) as exc:
        client.patch_firmware(1, expected=expected, firmware="7.4.13")
    assert TOKEN not in str(exc.value)
    assert len([r for r in state["requests"] if r[0] == "PATCH"]) == 1
    assert state["rows"][0]["custom_fields"]["firmware"] == ("7.4.13" if mode == "uncertain" else "7.4.10")


@pytest.mark.parametrize("mode", ["redirect", "forbidden", "huge", "next_evil", "duplicate"])
def test_failed_read_is_not_a_partial_list(https_server, monkeypatch, mode):
    state, origin, cert = https_server
    state["mode"] = mode
    monkeypatch.setattr(nb, "MAX_RESPONSE", 4096)
    client = nb.NetBoxClient(origin, LEGACY, "firmware", ca_file=cert)
    with pytest.raises(nb.NetBoxError) as exc:
        client.list_devices()
    assert LEGACY not in str(exc.value) and TOKEN not in str(exc.value)
    assert all(r[2] == "Token " + LEGACY for r in state["requests"])
    assert not any("evil.test" in r[1] for r in state["requests"])


def test_overall_deadline_blocks_slow_drip_after_connection_close(https_server):
    state, origin, cert = https_server
    state["mode"] = "drip"
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    start = time.monotonic()
    with pytest.raises(nb.NetBoxError):
        client.get_status(deadline=start + 0.30)
    assert time.monotonic() - start < 1.0


def test_stale_review_and_invalid_field_never_patch(https_server):
    state, origin, cert = https_server
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    expected = client.get_device(1)
    state["rows"][0]["name"] = "changed"
    with pytest.raises(nb.NetBoxError, match="stale_device"):
        client.patch_firmware(1, expected=expected, firmware="7.4.13")
    expected = client.get_device(1)
    state["field"]["type"]["value"] = "integer"
    with pytest.raises(nb.NetBoxError, match="invalid_firmware_field"):
        client.patch_firmware(1, expected=expected, firmware="7.4.13")
    assert not any(r[0] == "PATCH" for r in state["requests"])


def test_only_supported_conditional_write_versions(https_server):
    state, origin, cert = https_server
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    expected = client.get_device(1)
    state["version"] = "4.7.6"
    with pytest.raises(nb.NetBoxError, match="conditional_write_unavailable"):
        client.patch_firmware(1, expected=expected, firmware="7.4.13")
    state["mode"] = "missing_etag"
    with pytest.raises(nb.NetBoxError, match="conditional_write_unavailable"):
        client.patch_firmware(1, expected=client.get_device(1), firmware="7.4.13")
    assert not any(r[0] == "PATCH" for r in state["requests"])


@pytest.mark.parametrize(
    "origin",
    [
        "http://10.1.1.1",
        "https://127.0.0.1",
        "https://[::1]",
        "https://[::ffff:10.1.1.1]",
        "https://169.254.169.254",
        "https://[fe80::1]",
        "https://8.8.8.8",
        "https://name.test/api",
        "https://user@name.test",
        "https://name.test?x",
        "https://name.test#",
        "https://name.test:0",
        "https://name.test:65536",
        "https://name.test%2f",
        "https://name.test\\",
    ],
)
def test_reject_unsafe_origin(origin):
    with pytest.raises(nb.NetBoxError):
        nb.normalize_origin(origin)


def test_host_validation_and_dns_rebinding_rejected(monkeypatch):
    assert nb.normalize_origin("https://NETBOX.test:443/") == "https://netbox.test"
    assert nb.normalize_origin("https://[fd00::1]:8443/") == "https://[fd00::1]:8443"
    assert nb.normalize_origin("https://192.168.10.2") == "https://192.168.10.2"
    answers = [("192.168.1.2",), ("169.254.169.254",)]
    calls = []

    def resolve(host, port, *_):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip[0], port)) for ip in answers]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    with pytest.raises(nb.NetBoxError, match="destination_denied"):
        nb._resolve("netbox.test", 443, time.monotonic() + 1)
    answers.pop()
    assert nb._resolve("netbox.test", 443, time.monotonic() + 1) == "192.168.1.2"
    assert calls == ["netbox.test.", "netbox.test."]


def test_bad_ids_fields_and_token_never_network(https_server):
    state, origin, cert = https_server
    for field in ("firmware__x", "a/b", "a?b"):
        with pytest.raises(nb.NetBoxError):
            nb.NetBoxClient(origin, TOKEN, field, ca_file=cert)
    for token in ("bad\n", "Bearer " + TOKEN, "x" * 300):
        with pytest.raises(nb.NetBoxError):
            nb.NetBoxClient(origin, token, "firmware", ca_file=cert)
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    for pk in ("1/../../", 0, True, 2**64):
        with pytest.raises(nb.NetBoxError):
            client.get_device(pk)
    assert not state["requests"]


def test_device_status_and_nulls_conservative():
    item = record()
    item["tenant"] = item["platform"] = item["name"] = None
    item["custom_fields"]["firmware"] = None
    item["status"] = {"value": "decommissioning"}
    output = nb._parse_device(item, "firmware")
    assert output.name == "" and output.tenant_id is None and output.firmware is None
    assert output.status == "decommissioning"
    for field in ("device_type", "site", "custom_fields", "last_updated"):
        invalid = copy.deepcopy(item)
        invalid.pop(field)
        with pytest.raises(nb.NetBoxError):
            nb._parse_device(invalid, "firmware")


def test_too_many_records_explicit_no_truncation(https_server, monkeypatch):
    state, origin, cert = https_server
    monkeypatch.setattr(nb, "MAX_RECORDS", 2)
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    with pytest.raises(nb.NetBoxError, match="pagination_limit"):
        client.list_devices()
    assert len(state["requests"]) == 1


def test_pinned_https_never_resolves_again(https_server, monkeypatch):
    state, origin, cert = https_server

    def unexpected_dns(*_):
        pytest.fail("A pinned numeric TLS connection must not resolve the hostname again")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected_dns)
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    assert client.get_status() == "4.7.8"
    assert state["sni"] == ["netbox.test"]


def test_nonactive_device_no_firmware_write(https_server):
    state, origin, cert = https_server
    state["rows"][0]["status"]["value"] = "decommissioning"
    client = nb.NetBoxClient(origin, TOKEN, "firmware", ca_file=cert)
    with pytest.raises(nb.NetBoxError, match="stale_device"):
        client.patch_firmware(1, expected=client.get_device(1), firmware="7.4.13")
    assert not any(r[0] == "PATCH" for r in state["requests"])
