"""Public-only gating state, fail-closed readers and egress isolation."""

import json
import time
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from beacon.vendor_modules import (
    ARCHIVE,
    NATIVE,
    PUBLIC,
    initial_selection,
    projected_enabled,
    projected_product_generation,
)
from tools import compose_checker, run_fortinet_lifecycle
from tools.run_fortios_catalog import poll


def test_initial_selection_requires_supported_deployment():
    assert initial_selection("", archive=False) is None
    assert initial_selection("none", archive=False) == frozenset()
    assert initial_selection("fortinet,cisco,microsoft", archive=False) == NATIVE
    assert initial_selection("palo_alto,ubiquiti,juniper,mikrotik", archive=True) == ARCHIVE
    assert initial_selection("palo_alto,ubiquiti,juniper,mikrotik,hpe,netgate", archive=True) == PUBLIC
    with pytest.raises(ValueError):
        initial_selection("palo_alto", archive=False)
    with pytest.raises(ValueError):
        initial_selection("fortinet,unrecognized", archive=True)


def test_projection_fails_closed_when_missing_invalid_or_stale(tmp_path, monkeypatch):
    monkeypatch.setenv("BEACON_RUNTIME_VENDOR_MODULES_DIR", str(tmp_path))
    path = tmp_path / "state.json"
    assert not projected_enabled("fortinet", now=100)
    for value in (
        {"at": 50, "enabled": {"fortinet": True}},
        {"at": 101, "enabled": {"fortinet": True}},
        {"at": 99, "enabled": {"fortinet": "true"}},
        {"at": 99, "enabled": {}},
        [],
    ):
        path.write_text(json.dumps(value))
        assert not projected_enabled("fortinet", now=100)
    path.write_text(json.dumps({"at": 99, "enabled": {"fortinet": True, "cisco": False}}))
    assert projected_enabled("fortinet", now=100)
    assert not projected_enabled("cisco", now=100)


def test_catalog_projection_is_one_authoritative_offline_and_product_gate(tmp_path, monkeypatch):
    monkeypatch.setenv("BEACON_RUNTIME_VENDOR_MODULES_DIR", str(tmp_path))
    path = tmp_path / "state.json"
    value = {"at": time.time(), "native_catalog_available": True, "enabled": {"cisco": True},
             "products": {"cisco": ["asa"]}, "generation": {"cisco": 0}}

    def write():
        path.write_text(json.dumps(value))

    write()
    assert projected_product_generation("cisco", "asa") == 0
    assert projected_product_generation("cisco", "ftd") is None
    value["enabled"]["cisco"] = False
    write()
    assert projected_product_generation("cisco", "asa") is None
    value["enabled"]["cisco"] = True
    value["native_catalog_available"] = False
    write()
    assert projected_product_generation("cisco", "asa") is None
    value["native_catalog_available"] = True
    value["at"] = time.time() - 60
    write()
    assert projected_product_generation("cisco", "asa") is None
    value["at"] = time.time()
    write()
    monkeypatch.setenv("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", "0")
    assert projected_product_generation("cisco", "asa") is None


class StopWorker(Exception):
    pass


def test_catalog_module_pause_preserves_preferences_and_resumes(tmp_path):
    enabled = False
    refresh = Mock()
    cycles = 0

    def sleep(_seconds):
        nonlocal cycles, enabled
        cycles += 1
        if cycles == 1:
            assert refresh.call_count == 0
            enabled = True
        else:
            raise StopWorker

    with pytest.raises(StopWorker):
        poll(tmp_path, refresh, sleep=sleep, clock=lambda: 100, module_enabled=lambda: enabled)
    refresh.assert_called_once()
    assert json.loads((tmp_path / "state.json").read_text())["enabled"] is True


def test_lifecycle_and_checker_make_no_outbound_calls_when_paused(monkeypatch):
    monkeypatch.setattr(run_fortinet_lifecycle, "lifecycle_selection", lambda: None)
    monkeypatch.setattr(run_fortinet_lifecycle.time, "sleep", Mock(side_effect=StopWorker))
    subprocess = Mock()
    monkeypatch.setattr(run_fortinet_lifecycle.subprocess, "run", subprocess)
    with pytest.raises(StopWorker):
        run_fortinet_lifecycle.main()
    subprocess.assert_not_called()
    monkeypatch.setattr(compose_checker, "_credentials", lambda: ("synthetic", "synthetic"))
    monkeypatch.setattr(compose_checker, "projected_state", lambda _vendor: False)
    client = Mock()
    monkeypatch.setattr(compose_checker.httpx, "Client", client)
    assert compose_checker._cycle() == ("vendor paused", True)
    client.assert_not_called()


@pytest.mark.parametrize("filename", ["compose.yaml", "deploy/compose/compose.yaml"])
def test_egress_workers_receive_only_readonly_public_gate(filename):
    services = yaml.safe_load(Path(filename).read_text())["services"]
    for service_name in ("fortios-catalog", "fortinet-lifecycle", "checker"):
        service = services[service_name]
        assert service["networks"] == ["egress"]
        assert "vendor_modules:/var/lib/beacon/vendor-modules:ro" in service["volumes"]
        assert service["environment"]["BEACON_RUNTIME_VENDOR_MODULES_DIR"] == "/var/lib/beacon/vendor-modules"
        assert not any("DB_PASSWORD" in key or "DATABASE_URL" in key for key in service["environment"])
    assert "vendor_modules:/var/lib/beacon/vendor-modules" in services["web"]["volumes"]
    assert services["web"]["networks"] == ["database", "ingress"]
    assert services["evaluator"]["networks"] == ["database"]
    assert "vendor_modules:/var/lib/beacon/vendor-modules" in services["evaluator"]["volumes"]


def test_hybrid_archive_importer_has_no_egress_or_legacy_scope():
    services = yaml.safe_load(Path("compose.vendor-modules.yaml").read_text())["services"]
    assert services["cvelist"]["networks"] == ["database"]
    assert services["cvelist"]["environment"]["BEACON_VENDOR_MODULES_ARCHIVE"] == "1"
    assert services["vendor-catalog"]["networks"] == ["database", "egress"]
    assert services["cvelist"]["volumes"][0]["read_only"]
