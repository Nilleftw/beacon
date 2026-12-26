from pathlib import Path
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient

from fortiwatch import production, web_app
from fortiwatch.api import ProductionApiSettings
from fortiwatch.local_auth import LocalAuthSettings


def _app_fixture(monkeypatch, root: Path) -> None:
    monkeypatch.setattr(web_app, "_ROOT", root)
    def production_app() -> FastAPI:
        app = FastAPI()

        @app.get("/api/context")
        def context() -> dict[str, str]:
            return {"name": "Synthetic pilot"}

        return app

    monkeypatch.setattr(web_app, "create_production_app", production_app)


def test_serves_web_build_by_default_and_legacy_when_selected(monkeypatch, tmp_path: Path) -> None:
    _app_fixture(monkeypatch, tmp_path)
    for build, title in (("web/dist", "Beacon web"), ("frontend/dist", "Legacy")):
        directory = tmp_path / build
        directory.mkdir(parents=True)
        (directory / "index.html").write_text(f"<h1>{title}</h1>", encoding="utf-8")
    monkeypatch.delenv("FORTIWATCH_WEB_VARIANT", raising=False)
    with TestClient(web_app.create_app()) as client:
        assert client.get("/").text == "<h1>Beacon web</h1>"
        assert client.get("/api/context").json() == {"name": "Synthetic pilot"}
    monkeypatch.setenv("FORTIWATCH_WEB_VARIANT", "legacy")
    with TestClient(web_app.create_app()) as client:
        assert client.get("/").text == "<h1>Legacy</h1>"


def test_missing_web_build_never_falls_back_to_legacy(monkeypatch, tmp_path: Path) -> None:
    _app_fixture(monkeypatch, tmp_path)
    legacy = tmp_path / "frontend/dist"
    legacy.mkdir(parents=True)
    (legacy / "index.html").write_text("<h1>Legacy</h1>", encoding="utf-8")
    monkeypatch.delenv("FORTIWATCH_WEB_VARIANT", raising=False)
    with pytest.raises(RuntimeError, match="make build"):
        web_app.create_app()
    monkeypatch.setenv("FORTIWATCH_WEB_VARIANT", "../outside")
    with pytest.raises(RuntimeError, match="Unknown web interface variant"):
        web_app.create_app()


def test_production_shell_cannot_be_framed(monkeypatch, tmp_path: Path) -> None:
    # Exercise the actual production middleware and static shell; replace only
    # database-backed child app factories, and use no real services or credentials.
    monkeypatch.setattr(web_app, "_ROOT", tmp_path)
    build = tmp_path / "web/dist"
    build.mkdir(parents=True)
    (build / "index.html").write_text("<h1>Synthetic</h1>", encoding="utf-8")
    monkeypatch.delenv("FORTIWATCH_WEB_VARIANT", raising=False)
    auth = LocalAuthSettings("https://synthetic.example.test", "synthetic", "operator",
                             "unused", uuid4(), uuid4())
    settings = ProductionApiSettings("production", "postgresql+psycopg://unused", auth, True)
    data = FastAPI()
    previous_policy = "default-src 'none'; script-src 'none'"

    @data.get("/api/synthetic-report")
    def report() -> HTMLResponse:
        return HTMLResponse("<h1>Synthetic report</h1>", headers={"Content-Security-Policy": previous_policy})

    monkeypatch.setattr(production, "create_app", lambda _: data)
    monkeypatch.setattr(production, "create_local_auth_app", lambda *_: FastAPI())
    monkeypatch.setattr(web_app, "create_production_app", lambda: production.create_production_app(settings))
    with TestClient(web_app.create_app()) as client:
        shell = client.get("/")
        assert shell.status_code == 200 and shell.text == "<h1>Synthetic</h1>"
        assert shell.headers["X-Frame-Options"] == "DENY"
        assert shell.headers.get_list("Content-Security-Policy") == ["frame-ancestors 'none'"]
        assert shell.headers["X-Content-Type-Options"] == "nosniff"
        report_response = client.get("/api/synthetic-report")
        assert report_response.status_code == 200
        assert report_response.headers["X-Frame-Options"] == "DENY"
        assert report_response.headers.get_list("Content-Security-Policy") == [
            previous_policy, "frame-ancestors 'none'",
        ]
