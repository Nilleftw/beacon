"""Authenticated front end to the private backup socket."""

import json
import socket
from collections.abc import Callable
from typing import Any
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, SecretStr
from sqlalchemy import Engine

from fortiwatch.audit import record_audit
from fortiwatch.directory_admin import directory_role
from fortiwatch.inventory import TrustedPrincipal, authorize


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str
    password: SecretStr


SOCKET = "/run/fortiwatch/backup/service.sock"


def exchange(message: dict[str, Any]) -> bytes:
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(8)
        client.connect(SOCKET)
        client.sendall(json.dumps(message, ensure_ascii=False).encode() + b"\n")
        with client.makefile("rb") as stream:
            size = int.from_bytes(stream.read(4))
            if not 0 < size <= 73 * 1024**2:
                raise ValueError
            data = stream.read(size)
            if len(data) != size:
                raise ValueError
            return data


def install_backup_routes(
    app: FastAPI, engine: Engine, request_scope: Callable[..., tuple[TrustedPrincipal, UUID]],
) -> None:
    path = "/api/settings/maintenance/online"

    def run(
        request: Request, action: str, job: UUID | None = None, **extra: Any,
    ) -> Response | dict[str, Any]:
        write = action != "status"
        principal, tenant = request_scope(request, write=write)
        with engine.begin() as conn:
            if directory_role(conn, principal, lock=write) != "admin":
                raise PermissionError("Operator required")
            if write:
                assert job is not None
                authorize(conn, principal, tenant)
                record_audit(conn, tenant, principal.id, f"BACKUP_{action.upper()}_REQUESTED", job)
        try:
            data = exchange(dict(action=action, actor=str(principal.id), job=str(job), **extra))
            if action == "download" and data.startswith(b"Beacon-1\0"):
                return Response(
                    data,
                    media_type="application/octet-stream",
                    headers={
                        "Cache-Control": "no-store",
                        "Content-Disposition": 'attachment; filename="beacon.backup"',
                    },
                )
            state: dict[str, Any] = json.loads(data)
            if state["status"] == "conflict":
                raise HTTPException(409)
            return state
        except (OSError, ValueError, KeyError, TypeError):
            raise HTTPException(503) from None

    @app.get(path, response_model=None)
    def status(request: Request) -> Response | dict[str, Any]:
        return run(request, "status")

    @app.post(path, status_code=202, response_model=None)
    def start(request: Request, body: Start) -> Response | dict[str, Any]:
        password = body.password.get_secret_value()
        if body.mode not in ("full", "database") or not 16 <= len(password.strip()) <= len(password) <= 256:
            raise HTTPException(422)
        return run(request, "start", uuid4(), mode=body.mode, password=password)

    @app.post(path + "/{job}/cancel", response_model=None)
    def cancel(request: Request, job: UUID) -> Response | dict[str, Any]:
        return run(request, "cancel", job)

    @app.post(path + "/{job}/download", response_model=None)
    def download(request: Request, job: UUID) -> Response | dict[str, Any]:
        return run(request, "download", job)
