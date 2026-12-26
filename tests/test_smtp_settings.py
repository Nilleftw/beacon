"""Test the browser-facing API without an SMTP relay or real addresses."""

import os
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from beacon.smtp_settings import install_routes, load_gui_smtp_settings, load_smtp_settings


def test_smtp_api_redacts_secrets_and_requires_authorized_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_SETTINGS_DIR", str(tmp_path))
    app = FastAPI()

    def operator(request: Request) -> bool:
        return request.headers.get("x-test-role") == "operator"

    def authorize(request: Request) -> None:
        if not operator(request) or request.headers.get("x-test-csrf") != "valid":
            raise HTTPException(403)

    events = []
    install_routes(app, create_engine("sqlite://"), operator, authorize,
                   lambda _: (lambda action, operation: events.append((action, operation))))
    client = TestClient(app)
    path = "/api/settings/smtp"
    headers = {"x-test-role": "operator", "x-test-csrf": "valid"}
    data = {"enabled": True, "host": "smtp.example.net", "port": 587, "tls": "starttls",
            "sender": "beacon@example.net", "username": "relay", "password": "synthetic-token"}
    assert client.get(path).json() == {"managed": True, "can_manage": False, "source": "deployment"}
    assert client.put(path, json=data).status_code == 403
    assert client.put(path, json=data, headers={"x-test-role": "operator"}).status_code == 403
    assert client.put(path, json={**data, "tls": "none"}, headers=headers).status_code == 422
    assert not (tmp_path / "settings.json").exists()
    assert events == []
    assert load_gui_smtp_settings(os.environ) is None
    assert client.put(path, json=data, headers=headers).json()["secret_set"] is True
    assert [action for action, _ in events] == ["SMTP_SETTINGS_CHANGE_REQUESTED", "SMTP_SETTINGS_CHANGED"]
    assert events[0][1] == events[1][1]
    assert data["password"] not in client.get(path, headers=headers).text
    assert client.get(path).json() == {
        "managed": True, "can_manage": False, "source": "settings", "enabled": True,
    }
    assert (tmp_path / "settings.json").stat().st_mode & 0o777 == 0o600
    stored = load_smtp_settings(os.environ)
    assert stored and stored.password == data["password"]
    assert load_gui_smtp_settings(os.environ) == stored
    assert client.put(path, json=data, headers=headers).status_code == 200
    assert len(events) == 2  # unchanged settings are not an event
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

    monkeypatch.setenv("BEACON_RUNTIME_SMTP_SETTINGS_DIR", str(tmp_path))
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_HEARTBEAT_DIR", str(tmp_path / "worker"))
    app = FastAPI()
    install_routes(app, create_engine("sqlite://"), lambda _: True, lambda _: None,
                   lambda _: (lambda _action, _operation: None))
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


def test_smtp_atomic_write_failures_and_audit_order(tmp_path, monkeypatch):
    from beacon import smtp_settings

    monkeypatch.setenv("BEACON_RUNTIME_SMTP_SETTINGS_DIR", str(tmp_path))
    app = FastAPI()
    events: list[tuple[str, UUID]] = []
    rejected: str | None = None

    def audit(action: str, operation: UUID) -> None:
        if rejected == action:
            raise SQLAlchemyError("synthetic database failure")
        events.append((action, operation))

    install_routes(app, create_engine("sqlite://"), lambda _: True, lambda _: None, lambda _: audit)
    client = TestClient(app)
    path = "/api/settings/smtp"
    data = {"enabled": True, "host": "smtp.example.net", "port": 587, "tls": "starttls",
            "sender": "beacon@example.net", "username": ""}
    rejected = "SMTP_SETTINGS_CHANGE_REQUESTED"
    assert client.put(path, json=data).status_code == 503
    assert not (tmp_path / "settings.json").exists()
    assert events == []
    rejected = None
    assert client.put(path, json=data).status_code == 200
    saved = (tmp_path / "settings.json").read_bytes()
    events.clear()
    original_write = smtp_settings._write

    def unavailable(*_args):
        raise OSError("synthetic storage failure")

    monkeypatch.setattr(smtp_settings, "_write", unavailable)
    changed = {**data, "enabled": False}
    assert client.put(path, json=changed).status_code == 503
    assert (tmp_path / "settings.json").read_bytes() == saved
    assert [action for action, _ in events] == [
        "SMTP_SETTINGS_CHANGE_REQUESTED", "SMTP_SETTINGS_CHANGE_FAILED",
    ]
    assert events[0][1] == events[1][1]
    events.clear()
    monkeypatch.setattr(smtp_settings, "_write", original_write)
    rejected = "SMTP_SETTINGS_CHANGED"
    assert client.put(path, json=changed).status_code == 503
    assert load_gui_smtp_settings(os.environ) is None
    assert [action for action, _ in events] == ["SMTP_SETTINGS_CHANGE_REQUESTED"]
    # File state changed, but a durable request exists and the API did not claim success.
