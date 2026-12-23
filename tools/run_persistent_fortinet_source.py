"""Opt-in local, persistent store for the official current Fortinet RSS window."""

from __future__ import annotations

import argparse
import fcntl
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

import psycopg

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "data" / "fortinet-source"
PROJECT = "fortiwatch-source"


def _password() -> str:
    if STORE.is_symlink():
        raise ValueError("source store must not be a symlink")
    STORE.mkdir(parents=True, exist_ok=True, mode=0o700)
    STORE.chmod(0o700)
    path = STORE / "db-password"
    if path.is_symlink():
        raise ValueError("source database password file must not be a symlink")
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if path.stat().st_mode & 0o077:
            raise ValueError("source database password file has unsafe permissions")
        password = path.read_text().strip()
        if len(password) < 32 or "\n" in password or "\r" in password:
            raise ValueError("source database password file is invalid")
        return password
    password = secrets.token_urlsafe(48)
    with os.fdopen(handle, "w") as stream:
        stream.write(password + "\n")
    return password


def _port() -> int:
    value = os.environ.get("BEACON_SOURCE_DB_PORT", os.environ.get("FORTIWATCH_SOURCE_DB_PORT", "55433"))
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError("invalid source database port") from exc
    if not 1024 <= port <= 65535:
        raise ValueError("invalid source database port")
    return port


def _compose_env(password: str, port: int) -> dict[str, str]:
    return {**os.environ, "BEACON_SOURCE_DB_PASSWORD": password,
            "BEACON_SOURCE_DB_PORT": str(port)}


def _compose(env: dict[str, str], action: str) -> None:
    command = [str(ROOT / ".venv/bin/podman-compose"), "-f", str(ROOT / "compose.source.yaml"),
               "-p", PROJECT, action]
    if action == "up":
        command.append("-d")
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(f"source database {action} failed")


def _ready(password: str, port: int) -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(host="127.0.0.1", port=port, dbname="fortiwatch_source",
                                user="fortiwatch_source", password=password, connect_timeout=2):
                return
        except psycopg.OperationalError:
            time.sleep(0.5)
    raise RuntimeError("source database did not become ready")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "once", "stop"))
    args = parser.parse_args()
    if STORE.is_symlink():
        parser.error("source store must not be a symlink")
    STORE.mkdir(parents=True, exist_ok=True, mode=0o700)
    STORE.chmod(0o700)
    with (STORE / "runner.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("source runner is already active")
        port = _port()
        if args.action == "stop" and not (STORE / "db-password").exists():
            parser.error("source store has not been initialized")
        password = _password()
        env = _compose_env(password, port)
        if args.action == "stop":
            _compose(env, "down")
            print("Source database stopped; stored revisions and archive retained.")
            return 0
        _compose(env, "up")
        _ready(password, port)
        env["FORTIWATCH_DATABASE_URL"] = (
            f"postgresql+psycopg://fortiwatch_source:{quote(password, safe='')}"
            f"@127.0.0.1:{port}/fortiwatch_source"
        )
        migrated = subprocess.run([str(ROOT / ".venv/bin/python"), "-m", "alembic",
                                   "upgrade", "head"], cwd=ROOT, env=env, check=False)
        if migrated.returncode:
            return migrated.returncode
        env["FORTIWATCH_ENABLE_SOURCE_WORKER"] = "1"
        command = [str(ROOT / ".venv/bin/python"), "-m",
                   "tools.run_fortinet_source_worker", str(STORE / "archive")]
        if args.action == "once":
            command.append("--once")
        print("Source store ready. Current Fortinet RSS sync is starting.", flush=True)
        try:
            return subprocess.run(command, cwd=ROOT, env=env, check=False).returncode
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Source store error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
