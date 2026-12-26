import json
import re
import time
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from beacon.cisco_checker_control import enabled, install_routes, status
from tools import compose_checker


@pytest.fixture
def checker_paths(tmp_path, monkeypatch):
    control, cache = (tmp_path / name for name in ("control", "cache"))
    control.mkdir()
    cache.mkdir()
    monkeypatch.setenv("BEACON_RUNTIME_CISCO_CHECKER_DIR", str(control))
    monkeypatch.setenv("BEACON_RUNTIME_CISCO_CHECKER_CACHE", str(cache))
    monkeypatch.setattr(compose_checker, "SECRET", tmp_path / "secret")
    return control, cache


def test_checker_disabled_and_missing_configuration_make_no_network_calls(checker_paths, monkeypatch):
    control, _ = checker_paths

    def unexpected(*args, **kwargs):
        pytest.fail("disabled or unconfigured Checker cannot create an HTTP client")

    monkeypatch.setattr(compose_checker.httpx, "Client", unexpected)
    assert compose_checker._cycle() == ("unconfigured", False)
    compose_checker.SECRET.write_text('["synthetic client", "synthetic secret"]')
    assert compose_checker._cycle() == ("disabled", True)
    (control / "enabled.json").write_text('{"enabled": "true"}')
    assert compose_checker._cycle() == ("disabled", True)
    (control / "enabled.json").write_text('{"enabled": true}')
    compose_checker.SECRET.unlink()
    assert compose_checker._cycle() == ("unconfigured", False)


def test_checker_route_guards_settings_persistence_and_secrets(checker_paths):
    control, cache = checker_paths
    app = FastAPI()

    def authenticated(req: Request):
        if req.headers.get("session") not in {"operator", "viewer"}:
            raise HTTPException(401)

    def operator_csrf(req: Request):
        authenticated(req)
        if req.headers.get("session") != "operator" or req.headers.get("x-csrf-token") != "valid":
            raise HTTPException(403)

    install_routes(app, authenticated, operator_csrf, lambda req: req.headers.get("session") == "operator")
    path = "/api/cisco-checker"
    unauth = {}
    reader = {"session": "viewer"}
    operator = {"session": "operator", "x-csrf-token": "valid"}
    with TestClient(app) as client:
        assert client.get(path, headers=unauth).status_code == 401
        assert client.get(path, headers=reader).json()["phase"] == "unavailable"
        assert client.get(path, headers=reader).json()["can_manage"] is False
        assert client.put(path, headers=reader, json={"enabled": True}).status_code == 403
        assert client.put(path, headers={"session": "operator"}, json={"enabled": True}).status_code == 403
        assert client.put(path, headers=operator, json={"enabled": True}).status_code == 409
        assert not enabled(control)

        (cache / "status").write_text(json.dumps({
            "at": time.time(), "configured": True, "state": "disabled", "secret": "not to be exposed",
        }))
        assert "not to be exposed" not in client.get(path, headers=reader).text
        assert client.put(path, headers=operator, json={"enabled": "true"}).status_code == 422
        assert client.put(path, headers=operator, json={
            "enabled": True, "url": "https://example.test",
        }).status_code == 422
        active = client.put(path, headers=operator, json={"enabled": True})
        assert active.status_code == 200 and active.json()["phase"] == "starting"
        assert enabled(control)
        (cache / "success").write_text(json.dumps({"at": time.time(), "confirmed": True}))
        old = (cache / "success").read_bytes()
        (cache / "status").write_text(json.dumps({
            "at": time.time() - 150, "configured": True, "state": "active",
        }))
        view = client.get(path, headers=reader).json()
        assert view["phase"] == "unavailable" and not view["enabled"] and view["can_disable"]
        assert view["last_lookup_confirmed"]
        assert client.put(path, headers=operator, json={"enabled": False}).status_code == 200
        assert not enabled(control)
        assert (cache / "success").read_bytes() == old
    assert status(None, time.time())["phase"] == "not_configured"


def test_operator_can_store_credentials_without_readback(checker_paths, monkeypatch, tmp_path):
    control, _ = checker_paths
    private = tmp_path / "private"
    private.mkdir()
    monkeypatch.setenv("BEACON_RUNTIME_CISCO_CHECKER_CREDENTIALS_DIR", str(private))
    app = FastAPI()

    def operator_csrf(req: Request):
        if req.headers.get("session") != "operator" or req.headers.get("x-csrf-token") != "valid":
            raise HTTPException(403)

    install_routes(app, lambda _: None, operator_csrf, lambda req: req.headers.get("session") == "operator")
    endpoint = "/api/cisco-checker/credentials"
    body = {"client_id": "test-client-id", "client_secret": "synthetic-not-a-real-secret"}
    operator = {"session": "operator", "x-csrf-token": "valid"}
    with TestClient(app) as client:
        assert client.get(endpoint, headers=operator).status_code == 405
        assert client.put(endpoint, headers={"session": "viewer"}, json=body).status_code == 403
        assert client.put(endpoint, headers={"session": "operator"}, json=body).status_code == 403
        assert not list(private.iterdir())
        for invalid in ({"client_secret": "should-not-echo"}, {**body, "client_secret": "bad secret"}):
            result = client.put(endpoint, headers=operator, json=invalid)
            assert result.status_code == 422 and invalid["client_secret"] not in result.text
        response = client.put(endpoint, headers=operator, json=body)
        assert response.status_code == 201 and response.json()["credentials_saved"] is True
        assert not response.json()["enabled"] and not enabled(control)
        viewer = client.get("/api/cisco-checker", headers={"session": "viewer"}).json()
        assert viewer["can_configure"] is False
        for response in (response, client.get("/api/cisco-checker", headers=operator)):
            assert all(value not in response.text for value in body.values())
    assert (private / "credentials.json").stat().st_mode & 0o777 == 0o600
    compose_checker.SECRET.write_text('["previous-id","previous-secret"]')
    assert compose_checker._credentials() == tuple(body.values())
    (private / "credentials.json").unlink()
    assert compose_checker._credentials() == ("previous-id", "previous-secret")


@pytest.mark.parametrize("filename", ["compose.yaml", "compose.deploy.yaml"])
def test_checker_control_is_separate_from_public_advisories_and_credentials(filename):
    source = (Path(__file__).parents[1] / filename).read_text()

    def service(name):
        return re.search(rf"(?m)^  {name}:\n((?:    .*\n|\n)*)", source)[1]

    web, worker, planner, public = (service(name) for name in ("web", "checker", "checker-plan", "cisco"))
    assert "checker_control:/var/lib/beacon/checker-control\n" in web
    for part in (worker, planner):
        assert "checker_control:/var/lib/beacon/checker-control:ro\n" in part
    assert "BEACON_RUNTIME_CISCO_CHECKER_FILE" in worker
    assert "BEACON_RUNTIME_CISCO_CHECKER_FILE" not in web
    assert "BEACON_RUNTIME_CISCO_CHECKER_FILE" not in planner
    assert "checker_control" not in public
    assert source.count("\n  checker_control:") == 1

def test_checker_preserves_legacy_explicit_profile_without_enabling_new_installation(checker_paths):
    control, cache = checker_paths
    heartbeat = cache / "status"
    heartbeat.write_text(json.dumps({"at": time.time(), "configured": True, "state": "disabled"}))
    assert not enabled(control)
    heartbeat.write_text(json.dumps({"at": time.time(), "state": "idle"}))
    assert enabled(control)
    heartbeat.write_text(json.dumps({
        "at": time.time(), "configured": True, "state": "idle", "legacy_enabled": True,
    }))
    assert enabled(control)
    (control / "enabled.json").write_text('{"enabled": false}')
    assert not enabled(control)
    (control / "enabled.json").write_text('malformed explicit setting')
    assert not enabled(control)
