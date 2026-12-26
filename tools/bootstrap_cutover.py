"""Offline, single-node Compose CLI for the protected bootstrap Operator credential cutover."""

from __future__ import annotations

import argparse
import fcntl
import getpass
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any
from uuid import UUID, uuid4

from beacon.bootstrap_credential import BootMode, CutoverPlan
from beacon.local_auth import LocalAuthSettings, _valid_hash
from beacon.password_policy import PasswordPolicyError, validate_new_password
from tools.bootstrap_cutover_host import (
    IDENTITY_KEYS,
    HostCutoverUnavailable,
    LocalCompose,
    Observation,
    Scope,
    _env,
    _identity,
    _json_file,
    _read,
    stage_projections,
    verify_stopped_projection,
)

RECEIPT = ".beacon-bootstrap-cutover.json"
LOCK = ".beacon-bootstrap-cutover.lock"
MAX_ARCHIVE = 512 * 1024 * 1024


@contextmanager
def _project_lock(directory: Path) -> Iterator[None]:
    path = directory / LOCK
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise HostCutoverUnavailable("Project maintenance lock is unsafe")
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise HostCutoverUnavailable("Another cutover is using this Compose project") from None
            yield
    except OSError:
        raise HostCutoverUnavailable("Cannot obtain the protected project maintenance lock") from None


def _archive_digest(stream: IO[bytes]) -> str:
    digest = hashlib.sha256()
    remaining = MAX_ARCHIVE
    while part := stream.read(1024 * 1024):
        remaining -= len(part)
        if remaining < 0:
            raise OSError("Backup archive exceeds limit")
        digest.update(part)
    return digest.hexdigest()


@contextmanager
def _archive(path: Path) -> Iterator[tuple[IO[bytes], str]]:
    try:
        if path.resolve(strict=True) != path:
            raise OSError
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_mode & 0o077
                or not 1 <= info.st_size <= MAX_ARCHIVE
                or (os.geteuid() and info.st_uid != os.geteuid())
            ):
                raise OSError
            digest = _archive_digest(stream)
            stream.seek(0)
            yield stream, digest
    except OSError:
        raise HostCutoverUnavailable(
            "A protected, supported-size custom-format PostgreSQL archive is required"
        ) from None


def _receipt(path: Path) -> dict[str, Any] | None:
    if not path.exists() and not path.is_symlink():
        return None
    return _json_file(path)[1]


def _save_receipt(path: Path, receipt: dict[str, Any]) -> None:
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(receipt, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        dirfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except OSError:
        raise HostCutoverUnavailable("Could not save an exclusive durable maintenance receipt") from None


def _quiet(
    engine: LocalCompose,
    args: list[str],
    *,
    data: bytes | None = None,
    stream: IO[bytes] | None = None,
    timeout: int = 30,
) -> str:
    """Never forward docker/psql output that may contain configuration or PostgreSQL row data."""
    try:
        kwargs: dict[str, Any] = (
            {"input": data}
            if data is not None
            else {
                "stdin": stream if stream is not None else subprocess.DEVNULL,
            }
        )
        result = subprocess.run(
            [*engine.argv, *args],
            cwd=engine.scope.directory,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=timeout,
            **kwargs,
        )
        if not isinstance(result.stdout, bytes):
            raise HostCutoverUnavailable("Unexpected private maintenance subprocess output")
        return result.stdout.decode("utf-8", "strict")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise HostCutoverUnavailable("Private maintenance subprocess could not complete") from None


def _verify_backup(
    engine: LocalCompose,
    observed: Observation,
    archive: IO[bytes],
    local: LocalAuthSettings,
) -> None:
    """Restore a bounded archive into an ephemeral, offline instance of the observed DB image."""
    instance = "beacon-bootstrap-verify-" + uuid4().hex
    image = engine.image_id(observed.database_id)
    try:
        _quiet(
            engine,
            [
                "run",
                "--pull=never",
                "-d",
                "--name",
                instance,
                "--network=none",
                "--log-driver=none",
                "--pids-limit=64",
                "--tmpfs",
                "/var/lib/postgresql/data:rw,size=1073741824",
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_DB=beacon",
                "-e",
                "POSTGRES_USER=beacon_owner",
                image,
            ],
        )
        for _ in range(25):
            try:
                _quiet(
                    engine,
                    [
                        "exec",
                        instance,
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "beacon_owner",
                        "-d",
                        "beacon",
                    ],
                    timeout=5,
                )
                break
            except HostCutoverUnavailable:
                time.sleep(1)
        else:
            raise HostCutoverUnavailable("Isolated pre-cutover backup verifier did not become ready")
        _quiet(
            engine,
            [
                "exec",
                "-i",
                instance,
                "pg_restore",
                "-U",
                "beacon_owner",
                "-d",
                "beacon",
                "--exit-on-error",
                "--no-owner",
                "--no-acl",
                "-F",
                "c",
            ],
            stream=archive,
            timeout=180,
        )
        query = """
        SELECT json_build_array(
            EXISTS(SELECT 1 FROM principal_grants WHERE principal_id=:'principal'::uuid
                   AND tenant_id=:'tenant'::uuid AND role='admin'),
            EXISTS(SELECT 1 FROM msp_grants WHERE principal_id=:'principal'::uuid AND role='admin'),
            NOT EXISTS(SELECT 1 FROM bootstrap_local_credential)
        );
        """
        restored = _quiet(
            engine,
            [
                "exec",
                "-i",
                instance,
                "psql",
                "-XAtw",
                "-v",
                "ON_ERROR_STOP=1",
                "-v",
                f"principal={local.principal_id}",
                "-v",
                f"tenant={local.customer_tenant_id}",
                "-U",
                "beacon_owner",
                "-d",
                "beacon",
            ],
            data=query.encode(),
        )
        if json.loads(restored) != [True, True, True]:
            raise HostCutoverUnavailable(
                "Restored archive does not match the pre-cutover Operator and workspace"
            )
    finally:
        _discard(engine, instance)


def _discard(engine: LocalCompose, instance: str) -> None:
    # Only the unique name generated by this invocation, never an installation container.
    try:
        _quiet(engine, ["rm", "-f", "-v", instance])
    except HostCutoverUnavailable:
        # Distinguish an already removed helper from an unsafe leftover container.
        status = engine._call("ps", "-aq", "--filter", f"name=^{instance}$").strip()
        if status:
            raise HostCutoverUnavailable(
                "A disposable maintenance helper remains; keep the project offline"
            ) from None


def _source_values(engine: LocalCompose, observed: Observation) -> dict[str, Any]:
    env_text, _ = _read(engine.scope.directory / ".env")
    if engine.scope.layout == "source":
        return _env(env_text, IDENTITY_KEYS | {"BEACON_RUNTIME_OWNER_DB_PASSWORD"})
    if observed.master_dir is None:
        raise HostCutoverUnavailable("Canonical prebuilt credential volume was not found")
    return _json_file(observed.master_dir / "installation.json")[1]


def _settings(values: dict[str, Any], hash_value: str | None = None) -> LocalAuthSettings:
    configured_hash = hash_value or values.get("BEACON_RUNTIME_OPERATOR_HASH")
    username = values.get("BEACON_RUNTIME_OPERATOR_NAME", "operator")
    try:
        principal, tenant = (
            UUID(values["BEACON_RUNTIME_OPERATOR_ID"]),
            UUID(values["BEACON_RUNTIME_TENANT_ID"]),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HostCutoverUnavailable("Invalid canonical bootstrap identity") from None
    if (
        not isinstance(configured_hash, str)
        or not _valid_hash(configured_hash)
        or not isinstance(username, str)
    ):
        raise HostCutoverUnavailable("Invalid canonical bootstrap credential")
    return LocalAuthSettings("https://offline.invalid", "", username, configured_hash, principal, tenant)


def _owner(
    engine: LocalCompose,
    observed: Observation,
    local: LocalAuthSettings,
    values: dict[str, Any],
    *,
    mode: BootMode,
    operation: str,
    image: str,
    backup_id: UUID,
    passwords: tuple[str, str] | None = None,
) -> None:
    instance = "beacon-bootstrap-owner-" + uuid4().hex
    payload = {
        "operation": operation,
        "mode": mode,
        "database_password": values.get("BEACON_RUNTIME_OWNER_DB_PASSWORD"),
        "configured_hash": local.password_hash,
        "username": local.username,
        "principal": str(local.principal_id),
        "workspace": str(local.customer_tenant_id),
        "backup": str(backup_id),
    }
    if passwords is not None:
        payload.update(current_password=passwords[0], new_password=passwords[1])
    try:
        _quiet(
            engine,
            [
                "run",
                "--pull=never",
                "-i",
                "--name",
                instance,
                "--network",
                observed.network,
                "--log-driver=none",
                "--read-only",
                "--tmpfs",
                "/tmp",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--entrypoint",
                "python",
                image,
                "-m",
                "tools.bootstrap_cutover_owner",
            ],
            data=json.dumps(payload).encode(),
        )
    finally:
        _discard(engine, instance)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _passwords() -> tuple[str, str]:
    if not sys.stdin.isatty():
        raise HostCutoverUnavailable("A trusted interactive terminal is required for password entry")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            current = getpass.getpass("Current bootstrap password: ")
            new = getpass.getpass("New bootstrap password: ")
            again = getpass.getpass("Repeat new bootstrap password: ")
        except (getpass.GetPassWarning, EOFError, OSError):
            raise HostCutoverUnavailable("Could not read passwords securely") from None
    if new != again or new == current or any(not 16 <= len(value) <= 1024 for value in (current, new)):
        raise HostCutoverUnavailable(
            "Passwords did not match or do not meet the length and rotation requirements"
        )
    return current, new


def _snapshot(
    engine: LocalCompose,
    observed: Observation,
    marker: str,
    receipt: dict[str, Any],
) -> str:
    """Recover the previous hash only from an exact, protected still-unmodified projection."""
    current = _source_values(engine, observed).get("BEACON_RUNTIME_OPERATOR_HASH")
    choices = [current]
    if engine.scope.layout == "prebuilt" and observed.web_dir is not None:
        choices.append(_json_file(observed.web_dir / "service.json")[1].get("BEACON_RUNTIME_OPERATOR_HASH"))
    if any(
        not isinstance(value, str)
        or (value != marker and _fingerprint(value) != receipt["retired_fingerprint"])
        for value in choices
    ):
        raise HostCutoverUnavailable(
            "A protected credential projection no longer matches the maintenance receipt"
        )
    return next((str(value) for value in choices if value != marker), marker)


def run(
    engine: LocalCompose,
    *,
    phase: str,
    mode: BootMode,
    backup: Path,
    backup_id: UUID,
    image: str,
    maintenance: bool,
    password_input: Callable[[], tuple[str, str]] = _passwords,
) -> None:
    if phase not in ("prepare", "activate") or mode not in ("local", "hybrid"):
        raise HostCutoverUnavailable("Unsupported bootstrap maintenance phase or authentication mode")
    if not backup_id.int or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise HostCutoverUnavailable("An immutable candidate image ID and a backup reference are required")
    receipt_path = engine.scope.directory / RECEIPT
    with _project_lock(engine.scope.directory), _archive(backup) as (archive, archive_digest):
        observed = engine.observe(maintenance_confirmed=maintenance)
        values = _source_values(engine, observed)
        local = _settings(values)
        binding = engine.read_binding(observed)
        receipt = _receipt(receipt_path)
        identity = {
            "project": engine.scope.project,
            "layout": engine.scope.layout,
            "files": [str(p) for p in engine.scope.files],
            "database": observed.database_id,
            "master_dir": str(observed.master_dir) if observed.master_dir is not None else None,
            "web_dir": str(observed.web_dir) if observed.web_dir is not None else None,
            "network": observed.network,
            "backup_id": str(backup_id),
            "backup_digest": archive_digest,
            "image": image,
            "mode": mode,
            "username": local.username,
            "principal": str(local.principal_id),
            "workspace": str(local.customer_tenant_id),
        }
        if receipt is not None and (
            any(receipt.get(key) != value for key, value in identity.items())
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("retired_fingerprint", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("original_web", "")))
        ):
            raise HostCutoverUnavailable(
                "Maintenance receipt, database, backup or deployment identity differs"
            )
        if phase == "prepare":
            if binding is None:
                _verify_backup(engine, observed, archive, local)
                archive.seek(0)
                if _archive_digest(archive) != archive_digest:
                    raise HostCutoverUnavailable("Protected archive changed during offline verification")
                if observed != engine.observe(maintenance_confirmed=maintenance):
                    raise HostCutoverUnavailable("Project changed during offline backup verification")
                if receipt is None:
                    receipt = identity | {
                        "retired_fingerprint": _fingerprint(local.password_hash),
                        "original_web": observed.web_id,
                    }
                    _save_receipt(receipt_path, receipt)
                elif _fingerprint(local.password_hash) != receipt["retired_fingerprint"]:
                    raise HostCutoverUnavailable("Original credential changed before preparation")
                private_passwords = password_input()
                try:
                    validate_new_password(private_passwords[1], username=local.username)
                except PasswordPolicyError as exc:
                    raise HostCutoverUnavailable(str(exc)) from None
                if observed != engine.observe(maintenance_confirmed=maintenance):
                    raise HostCutoverUnavailable("Project changed during private password entry")
                _owner(
                    engine,
                    observed,
                    local,
                    values,
                    mode=mode,
                    operation="prepare",
                    image=image,
                    backup_id=backup_id,
                    passwords=private_passwords,
                )
                del private_passwords
                binding = engine.read_binding(observed)
            if receipt is None or binding is None or binding[4] != "PENDING" or not _valid_hash(binding[5]):
                raise HostCutoverUnavailable("No matching pending cutover to stage; keep the project offline")
            plan = CutoverPlan(binding[5])
            previous = _snapshot(engine, observed, plan.marker, receipt)
            stage_projections(
                engine,
                _settings(values, previous),
                plan,
                mode=mode,
                backup_id=backup_id,
                maintenance_confirmed=maintenance,
            )
            return
        if (
            not receipt
            or binding is None
            or binding[4] not in ("PENDING", "ACTIVE")
            or not _valid_hash(binding[5])
        ):
            raise HostCutoverUnavailable("No matching prepared cutover; keep the project offline")
        plan = CutoverPlan(binding[5])
        if engine.image_id(observed.web_id) != image:
            raise HostCutoverUnavailable(
                "Fresh stopped web container is not the selected immutable candidate"
            )
        _identity(values, local, plan.marker)
        before = Observation(
            observed.database_id,
            receipt["original_web"],
            observed.network,
            observed.master_dir,
            observed.web_dir,
        )
        checked = verify_stopped_projection(
            engine,
            local,
            plan,
            before,
            mode=mode,
            backup_id=backup_id,
            maintenance_confirmed=maintenance,
            expected_state="PENDING" if binding[4] == "PENDING" else "ACTIVE",
        )
        if checked != observed:
            raise HostCutoverUnavailable("Project changed before activation; keep the project offline")
        if binding[4] == "PENDING":
            _owner(
                engine,
                observed,
                local,
                values,
                mode=mode,
                operation="activate",
                image=image,
                backup_id=backup_id,
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "activate"))
    parser.add_argument("--engine", choices=("docker", "podman"), default="docker")
    parser.add_argument("--layout", choices=("source", "prebuilt"), required=True)
    parser.add_argument("--mode", choices=("local", "hybrid"), required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--compose-file", type=Path, action="append", required=True)
    parser.add_argument("--backup-archive", type=Path, required=True)
    parser.add_argument("--backup-id", type=UUID, required=True)
    parser.add_argument("--candidate-image", required=True)
    parser.add_argument("--offline-maintenance", action="store_true")
    args = parser.parse_args()
    try:
        engine = LocalCompose(
            args.engine, Scope(args.project, args.directory, tuple(args.compose_file), args.layout)
        )
        run(
            engine,
            phase=args.phase,
            mode=args.mode,
            backup=args.backup_archive,
            backup_id=args.backup_id,
            image=args.candidate_image,
            maintenance=args.offline_maintenance,
        )
        print(
            "Prepared; recreate the web container without starting it."
            if args.phase == "prepare"
            else "Active; leave the project offline until the new credential is verified."
        )
    except (HostCutoverUnavailable, ValueError, OSError, KeyboardInterrupt) as exc:
        # Only known, deliberately redacted host diagnostics may be printed.
        print(
            str(exc)
            if isinstance(exc, HostCutoverUnavailable)
            else "Cutover interrupted; keep the project offline.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
