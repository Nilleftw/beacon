"""Private single-node Compose cutover checks and synchronized config projections.

No command in this module starts/stops containers, activates a credential, or
observes a deployment other than the exact project supplied by a trusted caller.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from beacon.bootstrap_credential import BootMode, CutoverPlan
from beacon.local_auth import LocalAuthSettings, _valid_hash

Layout = Literal["source", "prebuilt"]
MAX_FILE = 64 * 1024
PROJECTION = "/run/beacon/config"


class HostCutoverUnavailable(RuntimeError):
    """Stable operator diagnostics with no config, secret, or daemon output."""


@dataclass(frozen=True)
class Scope:
    project: str
    directory: Path
    files: tuple[Path, ...]
    layout: Layout


@dataclass(frozen=True)
class Observation:
    database_id: str
    web_id: str
    network: str
    master_dir: Path | None = field(default=None, repr=False)
    web_dir: Path | None = field(default=None, repr=False)


META = (
    '{"id":{{json .Id}},"state":{{json .State.Status}},'
    '"labels":{{json .Config.Labels}},"networks":{{json .NetworkSettings.Networks}},'
    '"ports":{{json .HostConfig.PortBindings}},"mounts":{{json .Mounts}}}'
)


class LocalCompose:
    """Observe the selected local daemon directly; no remote contexts or forwarded instructions."""

    def __init__(self, engine: Literal["docker", "podman"], scope: Scope) -> None:
        if engine not in ("docker", "podman") or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,61}", scope.project):
            raise HostCutoverUnavailable("Invalid engine or project")
        if scope.layout not in ("source", "prebuilt") or not scope.files:
            raise HostCutoverUnavailable("A Compose layout and explicit files are required")
        if not scope.directory.is_absolute() or scope.directory.resolve() != scope.directory:
            raise HostCutoverUnavailable("Compose project directory must be canonical")
        if any(not p.is_absolute() or p.resolve() != p for p in scope.files):
            raise HostCutoverUnavailable("Compose filenames must be canonical")
        if any(
            os.environ.get(key)
            for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "CONTAINER_HOST", "CONTAINER_CONNECTION")
        ):
            raise HostCutoverUnavailable("Explicit remote or overridden daemon connections are unsupported")
        binary = shutil.which(engine)
        if binary is None:
            raise HostCutoverUnavailable("Local engine binary not found")
        self.engine = engine
        self.argv = [binary, "--remote=false"] if engine == "podman" else [binary]
        self.scope = scope
        if engine == "docker":
            try:
                endpoint = json.loads(
                    self._call("context", "inspect", "--format", "{{json .Endpoints.docker.Host}}")
                )
                socket = Path(endpoint.removeprefix("unix://")) if endpoint.startswith("unix://") else None
                local = socket is not None and socket.is_absolute() and stat.S_ISSOCK(socket.stat().st_mode)
            except (OSError, ValueError, AttributeError):
                local = False
            if not local or self._call("info", "--format", "{{.Swarm.LocalNodeState}}").strip() != "inactive":
                raise HostCutoverUnavailable("A local non-Swarm Docker daemon is required")
        elif self._call("info", "--format", "{{.Host.ServiceIsRemote}}").strip() != "false":
            raise HostCutoverUnavailable("A local Podman daemon is required")

    def _call(self, *args: str) -> str:
        try:
            proc = subprocess.run(
                [*self.argv, *args],
                cwd=self.scope.directory,
                check=True,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HostCutoverUnavailable("Cannot verify the local daemon state") from exc
        return proc.stdout

    def _inspect(self, *ids: str) -> list[dict[str, Any]]:
        try:
            selector = META.replace(".Id", ".ID", 1) if self.engine == "podman" else META
            rows = [
                json.loads(line) for line in self._call("inspect", "--format", selector, *ids).splitlines()
            ]
        except ValueError as exc:
            raise HostCutoverUnavailable("Unexpected local daemon metadata") from exc
        if len(rows) != len(ids) or any(not isinstance(item, dict) for item in rows):
            raise HostCutoverUnavailable("Incomplete local daemon metadata")
        return rows

    def observe(self, *, maintenance_confirmed: bool) -> Observation:
        if maintenance_confirmed is not True:
            raise HostCutoverUnavailable("An explicit single-node offline maintenance window is required")
        pref = "com.docker.compose."
        ids = self._call(
            "ps", "-aq", "--no-trunc", "--filter", f"label={pref}project={self.scope.project}"
        ).split()
        if not ids or any(not re.fullmatch(r"[0-9a-f]{64}", item) for item in ids):
            raise HostCutoverUnavailable("Could not identify all Compose containers")
        rows = self._inspect(*ids)
        if {row.get("id") for row in rows} != set(ids):
            raise HostCutoverUnavailable("Compose container list changed while checking")
        services: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            labels = row.get("labels") or {}
            if (
                labels.get(pref + "project") != self.scope.project
                or labels.get(pref + "project.working_dir") != str(self.scope.directory)
                or labels.get(pref + "project.config_files", "").split(",")
                != [str(p) for p in self.scope.files]
            ):
                raise HostCutoverUnavailable("Container labels do not match the Compose project and files")
            svc = labels.get(pref + "service", "")
            if not svc or (
                row.get("state") not in {"exited", "created", "configured", "stopped"} and svc != "db"
            ):
                raise HostCutoverUnavailable("A non-database Compose service is not stopped")
            services.setdefault(svc, []).append(row)
        if len(services.get("db", [])) != 1 or len(services.get("web", [])) != 1:
            raise HostCutoverUnavailable("Only one stopped web replica and one database are supported")
        db, web = services["db"][0], services["web"][0]
        networks = list(db.get("networks") or {})
        if db["state"] != "running" or db.get("ports") or len(networks) != 1:
            raise HostCutoverUnavailable("Database must be running on one private unpublished network")
        network = networks[0]
        if self._call("network", "inspect", "--format", "{{json .Internal}}", network).strip() != "true":
            raise HostCutoverUnavailable("Database network is not internal")
        members = set(self._call("ps", "-aq", "--no-trunc", "--filter", f"network={network}").split())
        if db["id"] not in members or members - set(ids):
            raise HostCutoverUnavailable("Unknown or ambiguous database network participants")
        master_dir = web_dir = None
        if self.scope.layout == "prebuilt":
            entries = services.get("initialize", [])
            if len(entries) != 1:
                raise HostCutoverUnavailable("Prebuilt initializer is missing or ambiguous")
            master_dir = _mount(entries[0], "/bootstrap", read_only=False)
            web_dir = _mount(web, PROJECTION, read_only=True)
        return Observation(db["id"], web["id"], network, master_dir, web_dir)

    def read_binding(self, observed: Observation) -> list[str] | None:
        # Local socket inside the observed, private database container only.
        query = (
            "SELECT json_build_array(principal_id,workspace_id,username,auth_mode,"
            "state,tombstone_hash,backup_id) "
            "FROM public.bootstrap_local_credential WHERE singleton=true"
        )
        output = self._call(
            "exec",
            observed.database_id,
            "psql",
            "-XAtw",
            "-U",
            "beacon_owner",
            "-d",
            "beacon",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            query,
        )
        try:
            binding = json.loads(output) if output.strip() else None
        except ValueError as exc:
            raise HostCutoverUnavailable("Observed database returned ambiguous binding state") from exc
        if binding is not None and (not isinstance(binding, list) or len(binding) != 7):
            raise HostCutoverUnavailable("Observed database returned ambiguous binding state")
        return binding

    def image_id(self, container: str) -> str:
        value = self._call("inspect", "--format", "{{.Image}}", container).strip().removeprefix("sha256:")
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise HostCutoverUnavailable("Could not verify an immutable local container image")
        return "sha256:" + value

    def require_pending(
        self,
        observed: Observation,
        local: LocalAuthSettings,
        plan: CutoverPlan,
        *,
        mode: BootMode,
        backup_id: UUID,
        state: Literal["PENDING", "ACTIVE"] = "PENDING",
    ) -> None:
        if state not in ("PENDING", "ACTIVE"):
            raise HostCutoverUnavailable("Unsupported bootstrap binding state")
        binding = self.read_binding(observed)
        if binding is None:
            raise HostCutoverUnavailable("Observed database has no readable pending cutover binding")
        if not backup_id.int or binding != [
            str(local.principal_id),
            str(local.customer_tenant_id),
            local.username,
            mode,
            state,
            plan.marker,
            str(backup_id),
        ]:
            raise HostCutoverUnavailable(
                "Pending binding does not match the observed database/identity/backup"
            )

    def verify_web_env(self, web_id: str, values: dict[str, str]) -> None:
        # Docker does not provide key lookup on its console output. Request only these
        # named projection fields; never include connection passwords or session keys.
        keys = set(values)
        selector = "".join(
            '{{range .Config.Env}}{{if eq (index (split . "=") 0) "' + key + '"}}{{println .}}{{end}}{{end}}'
            for key in sorted(keys)
        )
        entries = [
            line.split("=", 1)
            for line in self._call("inspect", "--format", selector, web_id).splitlines()
            if "=" in line
        ]
        projected = dict(entries)
        if len(projected) != len(entries):
            raise HostCutoverUnavailable("Stopped web container has duplicate credential settings")
        if "BEACON_RUNTIME_OPERATOR_NAME" in keys:
            projected.setdefault("BEACON_RUNTIME_OPERATOR_NAME", "operator")
        if "BEACON_RUNTIME_AUTH_MODE" in keys:
            projected.setdefault("BEACON_RUNTIME_AUTH_MODE", "local")
        if projected != values:
            raise HostCutoverUnavailable("Stopped web container has an outdated credential projection")


def _mount(row: dict[str, Any], destination: str, *, read_only: bool) -> Path:
    mounts = [m for m in row.get("mounts", []) if m.get("Destination") == destination]
    if len(mounts) != 1 or mounts[0].get("Type") != "volume" or mounts[0].get("RW") is not (not read_only):
        raise HostCutoverUnavailable("Prebuilt credential volume is not the expected protected mount")
    source = Path(mounts[0].get("Source", ""))
    if not source.is_absolute() or source.resolve() != source:
        raise HostCutoverUnavailable("Prebuilt credential volume location is not canonical")
    return source


def _read(path: Path) -> tuple[str, os.stat_result]:
    try:
        if path.resolve() != path or not path.is_absolute():
            raise ValueError
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_mode & 0o077
                or info.st_size > MAX_FILE
                or (os.geteuid() and info.st_uid != os.geteuid())
            ):
                raise ValueError
            value = stream.read(MAX_FILE + 1)
            if len(value) > MAX_FILE:
                raise ValueError
            return value.decode("utf-8"), info
    except (OSError, ValueError) as exc:
        raise HostCutoverUnavailable("Cannot read a protected canonical credential file") from exc


def _replace(path: Path, previous: str, data: str) -> None:
    latest, info = _read(path)
    if latest != previous:
        raise HostCutoverUnavailable("Credential file changed during the maintenance window")
    tempfile_name = ""
    if len(data.encode()) > MAX_FILE:
        raise HostCutoverUnavailable("Credential file exceeds size limit")
    try:
        fd, tempfile_name = tempfile.mkstemp(prefix=".bootstrap-cutover-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            if (info.st_uid, info.st_gid) != (os.geteuid(), os.getegid()):
                os.fchown(stream.fileno(), info.st_uid, info.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
            stream.write(data.encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tempfile_name, path)
        dirfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except OSError as exc:
        raise HostCutoverUnavailable("Could not update a protected projection; stay offline") from exc
    finally:
        if tempfile_name:
            Path(tempfile_name).unlink(missing_ok=True)
    if _read(path)[0] != data:
        raise HostCutoverUnavailable("Projection read-back failed; stay offline")


def _env(lines: str, keys: set[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in lines.splitlines():
        if line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        if key.startswith("BEACON_") and not key.startswith("BEACON_RUNTIME_"):
            key = "BEACON_RUNTIME_" + key.removeprefix("BEACON_")
        if sep and key in keys:
            try:
                words = shlex.split(value, comments=True)
            except ValueError as exc:
                raise HostCutoverUnavailable("Ambiguous Compose credential setting") from exc
            if key in result or len(words) != 1 or "$" in words[0]:
                raise HostCutoverUnavailable("Ambiguous Compose credential setting")
            result[key] = words[0]
    return result


def _edit_env(lines: str, values: dict[str, str]) -> str:
    _env(lines, set(values))
    out: list[str] = []
    remaining = dict(values)
    for line in lines.splitlines(keepends=True):
        key = line.partition("=")[0].strip().removeprefix("export ").strip()
        internal = (
            "BEACON_RUNTIME_" + key.removeprefix("BEACON_")
            if key.startswith("BEACON_") and not key.startswith("BEACON_RUNTIME_")
            else key
        )
        if internal in remaining:
            out.append(f"{key}='{remaining.pop(internal)}'\n")
        else:
            out.append(line)
    if out and not out[-1].endswith("\n"):
        out[-1] += "\n"
    for key, value in remaining.items():
        name = "BEACON_" + key.removeprefix("BEACON_RUNTIME_") if "BEACON_" in lines else key
        out.append(f"{name}='{value}'\n")
    return "".join(out)


IDENTITY_KEYS = {
    "BEACON_RUNTIME_OPERATOR_HASH",
    "BEACON_RUNTIME_OPERATOR_ID",
    "BEACON_RUNTIME_TENANT_ID",
    "BEACON_RUNTIME_OPERATOR_NAME",
}
FLAG = "BEACON_RUNTIME_BOOTSTRAP_DATABASE_CREDENTIAL"


def _identity(values: dict[str, Any], local: LocalAuthSettings, credential: str) -> None:
    try:
        matching = (
            values.get("BEACON_RUNTIME_OPERATOR_HASH") == credential
            and UUID(values["BEACON_RUNTIME_OPERATOR_ID"]) == local.principal_id
            and UUID(values["BEACON_RUNTIME_TENANT_ID"]) == local.customer_tenant_id
            and values.get("BEACON_RUNTIME_OPERATOR_NAME", "operator") == local.username
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        matching = False
    if not matching:
        raise HostCutoverUnavailable("Canonical and projected bootstrap identity/credential disagree")


def _json_file(path: Path) -> tuple[str, dict[str, Any]]:
    raw, _ = _read(path)
    try:

        def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result = dict(pairs)
            if len(result) != len(pairs):
                raise ValueError
            return result

        obj = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError) as exc:
        raise HostCutoverUnavailable("Prebuilt credential file is invalid") from exc
    if not isinstance(obj, dict):
        raise HostCutoverUnavailable("Prebuilt credential file is not a credential object")
    return raw, obj


def stage_projections(
    engine: LocalCompose,
    local: LocalAuthSettings,
    plan: CutoverPlan,
    *,
    mode: BootMode,
    backup_id: UUID,
    maintenance_confirmed: bool,
) -> Observation:
    """After the owner has committed PENDING, stage the inert marker without activating anything.

    Callers must hold their installation maintenance lock, retain the receipt until
    verification and keep all services stopped if any projection write fails.
    """
    if local.bootstrap_database_credential or not _valid_hash(plan.marker):
        raise HostCutoverUnavailable("Invalid bootstrap projection plan")
    observed = engine.observe(maintenance_confirmed=maintenance_confirmed)
    engine.require_pending(observed, local, plan, mode=mode, backup_id=backup_id)
    env_path = engine.scope.directory / ".env"
    env_text, _ = _read(env_path)
    flag = _env(env_text, {FLAG}).get(FLAG, "0")
    if flag not in ("0", "1"):
        raise HostCutoverUnavailable("Bootstrap runtime credential flag is ambiguous")
    if engine.scope.layout == "source":
        values = _env(env_text, IDENTITY_KEYS)
        prior = values.get("BEACON_RUNTIME_OPERATOR_HASH")
        if prior not in (local.password_hash, plan.marker):
            raise HostCutoverUnavailable("Unexpected source bootstrap projection")
        _identity(values, local, prior)
        if flag == "1" and prior != plan.marker:
            raise HostCutoverUnavailable("Source credential mode changed before projection")
        changes = {FLAG: "1", "BEACON_RUNTIME_OPERATOR_HASH": plan.marker}
    else:
        if observed.master_dir is None or observed.web_dir is None:
            raise HostCutoverUnavailable("Cannot locate protected prebuilt projections")
        prepared = []
        for path in (observed.master_dir / "installation.json", observed.web_dir / "service.json"):
            raw, data = _json_file(path)
            prior = data.get("BEACON_RUNTIME_OPERATOR_HASH")
            if prior not in (local.password_hash, plan.marker):
                raise HostCutoverUnavailable("Unexpected prebuilt bootstrap projection")
            _identity(data, local, prior)
            data["BEACON_RUNTIME_OPERATOR_HASH"] = plan.marker
            prepared.append((path, raw, json.dumps(data, separators=(",", ":"), ensure_ascii=False)))
        for path, raw, encoded in prepared:
            if engine.observe(maintenance_confirmed=maintenance_confirmed) != observed:
                raise HostCutoverUnavailable("Compose state changed while writing projections")
            _replace(path, raw, encoded)
        changes = {FLAG: "1"}
    if engine.observe(maintenance_confirmed=maintenance_confirmed) != observed:
        raise HostCutoverUnavailable("Compose state changed while writing projections")
    _replace(env_path, env_text, _edit_env(env_text, changes))
    return observed


def verify_stopped_projection(
    engine: LocalCompose,
    local: LocalAuthSettings,
    plan: CutoverPlan,
    before: Observation,
    *,
    mode: BootMode,
    backup_id: UUID,
    maintenance_confirmed: bool,
    expected_state: Literal["PENDING", "ACTIVE"] = "PENDING",
) -> Observation:
    """Verify a recreated, still-stopped web container; activation is deliberately separate."""
    current = engine.observe(maintenance_confirmed=maintenance_confirmed)
    if (
        current.database_id != before.database_id
        or current.network != before.network
        or current.web_id == before.web_id
    ):
        raise HostCutoverUnavailable("Recreate the stopped web container; database identity must not change")
    engine.require_pending(current, local, plan, mode=mode, backup_id=backup_id, state=expected_state)
    env_text, _ = _read(engine.scope.directory / ".env")
    if _env(env_text, {FLAG}).get(FLAG) != "1":
        raise HostCutoverUnavailable("Database credential flag is not present in the protected Compose file")
    if engine.scope.layout == "source":
        values = _env(env_text, IDENTITY_KEYS)
        _identity(values, local, plan.marker)
        values[FLAG] = "1"
        values["BEACON_RUNTIME_OPERATOR_NAME"] = local.username
        values["BEACON_RUNTIME_AUTH_MODE"] = "local" if mode == "local" else "oidc"
        engine.verify_web_env(current.web_id, values)
    else:
        if (
            current.master_dir is None
            or current.web_dir is None
            or current.master_dir != before.master_dir
            or current.web_dir != before.web_dir
        ):
            raise HostCutoverUnavailable("Prebuilt credential volume changed")
        for path in (current.master_dir / "installation.json", current.web_dir / "service.json"):
            _, data = _json_file(path)
            _identity(data, local, plan.marker)
        engine.verify_web_env(
            current.web_id,
            {
                FLAG: "1",
                "BEACON_RUNTIME_OPERATOR_NAME": local.username,
                "BEACON_RUNTIME_AUTH_MODE": "local" if mode == "local" else "oidc",
            },
        )
    if engine.observe(maintenance_confirmed=maintenance_confirmed) != current:
        raise HostCutoverUnavailable("Compose state changed after projection validation")
    return current
