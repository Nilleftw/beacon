"""Private LAN binding and certificate identity for the disposable phone demo."""

import ipaddress
import json
from types import SimpleNamespace

import pytest
from cryptography import x509

from fortiwatch.local_auth import verify_password
from tools import run_integration


def test_lan_demo_prefers_active_private_wifi_and_rejects_public_address(monkeypatch):
    interfaces = [
        {"ifname": "eth0", "flags": ["UP"], "addr_info": [{"local": "10.0.0.5"}]},
        {"ifname": "wlan0", "flags": ["UP"], "addr_info": [{"local": "192.168.42.17"}]},
        {"ifname": "wlan1", "flags": ["UP"], "addr_info": [{"local": "8.8.8.8"}]},
        {"ifname": "wlan2", "flags": [], "addr_info": [{"local": "192.168.42.18"}]},
        {"ifname": "podman0", "flags": ["UP"], "addr_info": [{"local": "10.88.0.1"}]},
    ]
    monkeypatch.setattr(run_integration.subprocess, "run", lambda *_args, **_kwargs:
                        SimpleNamespace(returncode=0, stdout=json.dumps(interfaces)))
    assert run_integration.lan_ipv4() == "192.168.42.17"


def test_lan_demo_fails_without_private_lan_address(monkeypatch):
    interfaces = [{"ifname": "wlan0", "flags": ["UP"],
                   "addr_info": [{"local": "8.8.8.8"}]}]
    monkeypatch.setattr(run_integration.subprocess, "run", lambda *_args, **_kwargs:
                        SimpleNamespace(returncode=0, stdout=json.dumps(interfaces)))
    with pytest.raises(RuntimeError, match="private LAN"):
        run_integration.lan_ipv4()


def test_lan_demo_certificate_matches_displayed_ip(tmp_path):
    _key, cert_path = run_integration.demo_certificate(tmp_path, "192.168.42.17")
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert ipaddress.IPv4Address("192.168.42.17") in names.get_values_for_type(x509.IPAddress)


def test_disposable_demo_login_generates_fresh_password_and_matching_hash():
    first, first_hash = run_integration.generate_demo_login()
    second, second_hash = run_integration.generate_demo_login()
    assert len(first) >= 16
    assert len(second) >= 16
    assert first != second
    assert first not in first_hash
    assert second not in second_hash
    assert verify_password(first, first_hash)
    assert verify_password(second, second_hash)
    assert not verify_password(second, first_hash)
