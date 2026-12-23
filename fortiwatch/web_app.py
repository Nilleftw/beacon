"""Serve the built frontend and production-auth API on one origin."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from fortiwatch.production import create_production_app

_ROOT = Path(__file__).resolve().parents[1]
_UI_BUILDS = {
    "legacy": "frontend/dist",
    "web": "web/dist",
}


def create_app() -> FastAPI:
    ui = os.environ.get("FORTIWATCH_WEB_VARIANT", "web")
    if ui not in _UI_BUILDS:
        raise RuntimeError("Unknown web interface variant")
    frontend = _ROOT / _UI_BUILDS[ui]
    if not (frontend / "index.html").is_file():
        target = "make legacy-build" if ui == "legacy" else "make build"
        raise RuntimeError(f"Built {ui} frontend is required; run {target}")
    app = create_production_app()
    app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
    return app
