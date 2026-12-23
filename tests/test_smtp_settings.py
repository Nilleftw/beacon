"""Test the browser-facing API without an SMTP relay or real addresses."""

import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from fortiwatch.smtp_settings import install_routes, load_gui_smtp_settings, load_smtp_settings


def test_smtp_api_redacts_secrets_and_requires_authorized_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("FW_SMTP_SETTINGS_DIR", str(tmp_path))
    app = FastAPI()

    def operator(request: Request) -> bool:
        return request.headers.get("x-test-role") == "operator"

    def authorize(request: Request) -> None:
        if not operator(request) or request.headers.get("x-test-csrf") != "valid":
            raise HTTPException(403)

    install_routes(app, create_engine("sqlite://"), operator, authorize)
    client = TestClient(app)
    path = "/api/settings/smtp"
    headers = {"x-test-role": "operator", "x-test-csrf": "valid"}
    data = {"enabled": True, "host": "smtp.example.net", "port": 587, "tls": "starttls",
            "sender": "beacon@example.net", "username": "relay", "password": "synthetic-token"}
    assert client.get(path).json() == {"managed": True, "can_manage": False, "source": "deployment"}
    assert client.put(path, json=data).status_code == 403
    assert client.put(path, json=data, headers={"x-test-role": "operator"}).status_code == 403
    assert client.put(path, json={**data, "tls": "none"}, headers=headers).status_code == 422
    assert not list(tmp_path.iterdir())
    assert load_gui_smtp_settings(os.environ) is None
    assert client.put(path, json=data, headers=headers).json()["secret_set"] is True
    assert data["password"] not in client.get(path, headers=headers).text
    assert client.get(path).json() == {
        "managed": True, "can_manage": False, "source": "settings", "enabled": True,
    }
    assert (tmp_path / "settings.json").stat().st_mode & 0o777 == 0o600
    stored = load_smtp_settings(os.environ)
    assert stored and stored.password == data["password"]
    assert load_gui_smtp_settings(os.environ) == stored
    data.pop("password")
    assert client.put(path, json={**data, "port": 465}, headers=headers).status_code == 422
    assert client.put(path, json={**data, "enabled": False}, headers=headers).status_code == 200
    assert load_smtp_settings(os.environ) is None
    assert load_gui_smtp_settings(os.environ) is None
    assert client.post(path + "/test", headers=headers, json={
        "id": "00000000-0000-0000-0000-000000000001", "recipient": "example@example.net",
    }).status_code == 409


def test_smtp_heartbeat_requires_a_recent_worker_before_enqueue(tmp_path, monkeypatch):
    from time import time
    from uuid import uuid4

    monkeypatch.setenv("FW_SMTP_SETTINGS_DIR", str(tmp_path))
    monkeypatch.setenv("FW_SMTP_HEARTBEAT_DIR", str(tmp_path / "worker"))
    app = FastAPI()
    install_routes(app, create_engine("sqlite://"), lambda _: True, lambda _: None)
    client = TestClient(app)
    path = "/api/settings/smtp"
    saved = client.put(path, json={
        "enabled": True, "host": "smtp.example.net", "port": 587, "tls": "starttls",
        "sender": "beacon@example.net", "username": "",
    })
    assert saved.json()["worker_ready"] is False
    message = {"id": str(uuid4()), "recipient": "recipient@example.net"}
    assert client.post(path + "/test", json=message).status_code == 503
    heartbeat = tmp_path / "worker" / "ready"
    heartbeat.parent.mkdir()
    heartbeat.touch()
    assert client.get(path).json()["worker_ready"] is True
    for timestamp in (time() - 46, time() + 60):
        os.utime(heartbeat, (timestamp, timestamp))
        assert client.get(path).json()["worker_ready"] is False
        assert client.post(path + "/test", json=message).status_code == 503
