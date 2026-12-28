"""Only synthetic releases and transport. No external API or credentials."""

import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
import yaml

from beacon.cisco_first_fixed import Scope, cached
from tools import compose_checker as worker

SCOPE = Scope("asa", "Cisco Firepower 1000 Series", "9.18.4.24", "cisco-sa-synthetic", "a" * 64)
TRACK = {"id": SCOPE.advisory, "version": "1.0", "status": "final",
         "current_release_date": "2026-01-03T00:00:00Z"}


@pytest.mark.parametrize("file", ["compose.yaml", "deploy/compose/compose.yaml"])
def test_default_worker_isolation(file):
    services = yaml.safe_load(Path(file).read_text())["services"]
    plan, client = services["checker-plan"], services["checker"]
    assert "profiles" not in plan and "profiles" not in client
    assert plan["networks"] == ["database"] and client["networks"] == ["egress"]
    control, credentials = "/var/lib/beacon/checker-control", "/var/lib/beacon/checker-credentials"
    assert client["environment"] == {
        "BEACON_RUNTIME_VENDOR_MODULES_DIR": "/var/lib/beacon/vendor-modules",
        "BEACON_RUNTIME_CISCO_CHECKER_CACHE": "/var/lib/beacon/checker",
        "BEACON_RUNTIME_CISCO_CHECKER_DIR": control,
        "BEACON_RUNTIME_CISCO_CHECKER_CREDENTIALS_DIR": credentials,
    }
    assert plan["environment"]["BEACON_RUNTIME_CISCO_CHECKER_DIR"] == control
    assert "BEACON_RUNTIME_CISCO_CHECKER_CREDENTIALS_DIR" not in plan["environment"]
    assert f"checker_control:{control}:ro" in plan["volumes"]
    assert f"checker_control:{control}:ro" in client["volumes"]
    assert f"checker_credentials:{credentials}:ro" in client["volumes"]
    assert all("checker_credentials" not in str(v) for v in plan["volumes"])
    assert f"checker_control:{control}" in services["web"]["volumes"]
    assert f"checker_credentials:{credentials}" in services["web"]["volumes"]
    assert "checker_cache:/var/lib/beacon/checker:ro" in services["web"]["volumes"]
    assert "checker_plan:/var/lib/beacon/plan:ro" in client["volumes"]
    assert "vendor_modules:/var/lib/beacon/vendor-modules:ro" in client["volumes"]
    assert client["read_only"] and client["cap_drop"] == ["ALL"]
    secret, = [v for v in client["volumes"] if isinstance(v, dict)]
    assert secret["target"] == str(worker.SECRET) and secret["read_only"]
    assert not secret["bind"]["create_host_path"]
    for name, service in services.items():
        if name != "checker":
            assert "BEACON_RUNTIME_CISCO_CHECKER_FILE" not in str(service)
    assert "checker" not in str(services["cisco"])


def test_checkpoint_and_status(monkeypatch, tmp_path):
    root = tmp_path / "cache"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("BEACON_RUNTIME_CISCO_CHECKER_CACHE", str(root))
    control = tmp_path / "control"
    control.mkdir(mode=0o700)
    monkeypatch.setenv("BEACON_RUNTIME_CISCO_CHECKER_DIR", str(control))
    monkeypatch.delenv("BEACON_RUNTIME_CISCO_CHECKER_CREDENTIALS_DIR", raising=False)
    monkeypatch.setattr(worker, "PLAN", tmp_path / "plan")
    monkeypatch.setattr(worker, "SECRET", tmp_path / "credential")
    now = 1800000000
    monkeypatch.setattr(worker.time, "time", lambda: now)
    sleeps = []
    monkeypatch.setattr(worker.time, "sleep", sleeps.append)
    calls = []
    scopes = [replace(SCOPE, installed=f"9.18.4.{i}") for i in range(10, 21)]

    def respond(request):
        calls.append(request.method)
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "temporary-token"})
        version = request.url.params["version"]
        if version.endswith(".18"):
            return httpx.Response(429, headers={"Retry-After": "900"})
        if version.endswith(".17"):
            return httpx.Response(200, json={"advisories": []})
        return httpx.Response(200, json={"advisories": [{
            "advisoryId": SCOPE.advisory, "version": "1.0", "status": "Final",
            "lastUpdated": TRACK["current_release_date"], "iosRelease": [version],
            "platforms": [{"platformAlias": "FPR1000", "firstFixes": [{"name": "9.18.4.94"}]}],
        }]})

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(respond), **kw))
    monkeypatch.setattr(worker, "authorized_pending", lambda *_: (
        (s, TRACK | {"other": "excluded"}) for s in scopes if not cached(s)[1]
    ))
    assert "off or unconfigured" in worker.status()
    worker.publish(None, None)
    assert "excluded" not in worker.PLAN.read_text()
    assert worker.cycle() == "unconfigured"
    worker.SECRET.write_text('["demo", "synthetic-secret"]')
    assert worker.cycle() == "disabled" and not calls
    assert worker._cycle() == ("disabled", True)
    worker.save("status", {"state": "disabled", "configured": True, "at": now})
    from beacon.cisco_checker_control import set_enabled
    assert set_enabled(control, True, now)["enabled"]
    assert worker.cycle() == "active"
    assert calls == ["POST"] + ["GET"] * 8 and sleeps == [1] * 7
    assert cached(scopes[0]) == ("9.18.4.94", True)
    assert cached(scopes[7]) == (None, True)
    assert "fix not confirmed" in worker.status()
    success = (root / "success").read_bytes()
    worker.publish(None, None)
    assert worker.cycle() == "idle" and len(calls) == 9
    now += 301
    assert worker.cycle() == "waiting for fresh assessment"
    worker.publish(None, None)
    assert worker.cycle() == "retry scheduled"
    assert json.loads((root / "retry").read_bytes())["after"] == now + 900
    worker.save("status", {"state": "retry scheduled", "at": now})
    now += 600
    worker.publish(None, None)
    assert worker.cycle() == "retry scheduled" and len(calls) == 11
    assert "stale or stopped" in worker.status()
    assert (root / "success").read_bytes() == success
    for path in root.iterdir():
        assert "synthetic-secret" not in path.read_text() and "temporary-token" not in path.read_text()
    now += 3600
    assert cached(scopes[7]) == (None, False) and cached(scopes[0])[1]
    now += 86400
    assert not cached(scopes[0])[1]
