"""Private, single-job backup worker. Only the Unix socket is shared with web."""

import hashlib
import io
import json
import os
import select
import socket
import subprocess
import threading
import time
import zipfile
from pathlib import Path
from uuid import UUID

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from beacon.production_guard import EXPECTED_MIGRATION

SCHEMA = EXPECTED_MIGRATION
PRE_NAMESPACE_SCHEMA = "0106_login_protection"
LIMIT = 64 * 1024**2
MAX_PACKAGE = LIMIT + 9 * 1024**2
MAGIC = b"Beacon-1\0"
SOCKET = "/run/beacon/backup/service.sock"
FILES = (
    "smtp-settings/settings.json",
    "entra-settings/settings.json",
    "entra-graph-settings/settings.json",
    "checker-control/enabled.json",
    "checker-credentials/credentials.json",
    "release-notices/state.json",
    "tls/server.crt",
    "tls/server.key",
)
IDS = ("BEACON_RUNTIME_TENANT_ID", "BEACON_RUNTIME_OPERATOR_ID", "BEACON_RUNTIME_EVALUATOR_ID")


def cipher(password, salt):
    if not isinstance(password, str) or not 16 <= len(password.strip()) <= len(password) <= 256:
        raise ValueError
    return AESGCM(Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode()))


def pack(parts, mode, ids, password):
    manifest = dict(
        version=1,
        schema=SCHEMA,
        postgres=17,
        mode=mode,
        identities=ids,
        created=int(time.time()),
        sha256={k: hashlib.sha256(v).hexdigest() for k, v in parts.items()},
    )
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        for name, value in parts.items():
            archive.writestr(name, value)
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + cipher(password, salt).encrypt(nonce, stream.getvalue(), MAGIC)


def unpack(blob, password, *, namespace_migration=False):
    if not blob.startswith(MAGIC) or len(blob) > MAX_PACKAGE:
        raise ValueError
    data = memoryview(blob)[len(MAGIC) :]
    raw = cipher(password, bytes(data[:16])).decrypt(bytes(data[16:28]), data[28:], MAGIC)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if (
            len(names) != len(set(names))
            or set(names) - {*FILES, "manifest.json", "database.dump"}
            or any(
                i.compress_type or i.file_size > (LIMIT if i.filename == "database.dump" else 1024**2)
                for i in archive.infolist()
            )
        ):
            raise ValueError
        manifest = json.loads(archive.read("manifest.json"))
        parts = {k: archive.read(k) for k in names if k != "manifest.json"}
    ids = manifest["identities"]
    expected_ids = (
        tuple("FW_" + key.removeprefix("BEACON_RUNTIME_") for key in IDS) if namespace_migration else IDS
    )
    expected_schema = PRE_NAMESPACE_SCHEMA if namespace_migration else SCHEMA
    if (
        manifest["version"] != 1
        or manifest["schema"] != expected_schema
        or manifest["postgres"] != 17
        or set(ids) != set(expected_ids)
        or len({UUID(v) for v in ids.values()} | {UUID(int=0)}) != 4
        or manifest["mode"] not in ("full", "database")
        or (manifest["mode"] == "database" and len(parts) != 1)
        or (manifest["mode"] == "full" and not set(FILES[-2:]) <= parts.keys())
        or not parts["database.dump"].startswith(b"PGDMP")
        or manifest["sha256"] != {k: hashlib.sha256(v).hexdigest() for k, v in parts.items()}
    ):
        raise ValueError
    return {new: ids[old] for old, new in zip(expected_ids, IDS, strict=True)}, parts


def settings(root):
    result = {}
    for name in FILES:
        try:
            with os.fdopen(os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                result[name] = f.read(1024**2 + 1)
            if len(result[name]) > 1024**2:
                raise ValueError
        except FileNotFoundError:
            if name.startswith("tls/"):
                raise
    return result


def dump(config, stop, host="db", port=5432):
    env = dict(
        PATH=os.environ["PATH"],
        PGHOST=host,
        PGPORT=str(port),
        PGDATABASE="beacon",
        PGUSER="beacon_backup",
        PGPASSWORD=config["BEACON_RUNTIME_BACKUP_DB_PASSWORD"],
        PGCONNECT_TIMEOUT="5",
    )
    with psycopg.connect(
        host=host,
        port=port,
        dbname="beacon",
        user=env["PGUSER"],
        password=env["PGPASSWORD"],
        connect_timeout=5,
        options="-c statement_timeout=5000",
    ) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if conn.info.server_version // 10000 != 17 or conn.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchall() != [(SCHEMA,)]:
            raise ValueError
        # A legacy config-backed password or unclaimed first login cannot be
        # recovered using the fresh target's independent bootstrap secrets.
        if not conn.execute(
            "SELECT 1 FROM bootstrap_local_credential WHERE state='ACTIVE' AND auth_mode='local' "
            "AND initial_hash IS DISTINCT FROM password_hash AND principal_id=%s AND workspace_id=%s",
            (config["BEACON_RUNTIME_OPERATOR_ID"], config["BEACON_RUNTIME_TENANT_ID"]),
        ).fetchone():
            raise ValueError
        snapshot = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
        deadline = time.monotonic() + 300
        with subprocess.Popen(
            ["pg_dump", "-Fc", "-w", "--exclude-table-data=public.api_tokens",
             "--lock-wait-timeout=3s", "--snapshot", snapshot],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                output = io.BytesIO()
                while not stop.is_set() and time.monotonic() < deadline and output.tell() <= LIMIT:
                    if select.select([proc.stdout], [], [], 0.25)[0]:
                        block = os.read(proc.stdout.fileno(), 65536)
                        if not block:
                            if proc.wait(timeout=5) == 0:
                                return output.getvalue()
                            break
                        output.write(block)
                raise ValueError
            finally:
                if proc.poll() is None:
                    proc.kill()


class Worker:
    def __init__(self, config, root=Path("/var/lib/beacon"), database=dump):
        self.config, self.root, self.database = config, root, database
        self.lock = threading.Lock()
        self.state = {"status": "idle"}
        self.output = None
        self.stop = threading.Event()

    def create(self, mode, password):
        try:
            parts = settings(self.root) if mode == "full" else {}
            db = self.database(self.config, self.stop)
            if self.stop.is_set() or (mode == "full" and parts != settings(self.root)):
                raise ValueError
            parts["database.dump"] = db
            result = pack(parts, mode, {k: self.config[k] for k in IDS}, password)
        except Exception:
            result = None
        with self.lock:
            self.output = None if self.stop.is_set() else result
            self.state["status"] = "ready" if self.output else "cancelled" if self.stop.is_set() else "failed"
            self.expiry = time.monotonic() + 600

    def handle(self, action, actor, job="", mode="", password=""):
        with self.lock:
            if self.output and self.expiry <= time.monotonic():
                self.output = None
                self.state = {"status": "expired"}
            if action == "start" and self.state["status"] != "running" and not self.output:
                if (
                    mode not in ("full", "database")
                    or not 16 <= len(password.strip()) <= len(password) <= 256
                ):
                    raise ValueError
                self.actor = str(UUID(actor))
                self.state = {"status": "running", "job": str(UUID(job)), "mode": mode}
                self.stop.clear()
                threading.Thread(target=self.create, args=(mode, password), daemon=True).start()
            elif action != "status":
                if self.state.get("job") != job or self.actor != actor:
                    return {"status": "conflict"}
                if action == "download" and self.output:
                    result, self.output = self.output, None
                    self.state = {"status": "downloaded"}
                    return result
                if action != "cancel" or self.state["status"] not in ("running", "ready"):
                    return {"status": "conflict"}
                self.stop.set()
                if self.output:
                    self.output = None
                    self.state = {"status": "cancelled"}
            if self.state["status"] in ("running", "ready") and actor != self.actor:
                return {"status": "busy"}
            return self.state.copy()


def serve(worker, path=SOCKET):
    os.umask(0o077)
    Path(path).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        server.listen(8)
        server.settimeout(2)
        while True:
            worker.handle("status", "")
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(5)
                try:
                    with client.makefile("rb") as stream:
                        result = worker.handle(**json.loads(stream.readline(4096)))
                    data = result if isinstance(result, bytes) else json.dumps(result).encode()
                    client.sendall(len(data).to_bytes(4))
                    client.sendall(data)
                except (OSError, ValueError, TypeError, AttributeError):
                    continue
                finally:
                    result = data = None


if __name__ == "__main__":
    serve(Worker(json.loads(Path("/run/beacon/config/service.json").read_text())))
