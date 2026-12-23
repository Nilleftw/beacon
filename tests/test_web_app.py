from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fortiwatch import web_app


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
