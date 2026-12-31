"""Host-only, encrypted cold snapshot and new-project recovery.

Never invoked by the web process. The host operator already controls the local
container engine. Refuse shared/external volumes, untrusted archive paths and
in-place restoration. PostgreSQL file-system backups require a stopped cluster.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import BinaryIO


class BackupError(RuntimeError):
    pass


FORMAT = 2
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_METADATA = 1024 * 1024


def run(
    args: list[str], *, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None, capture: bool = False
) -> str:
    # Never print config or command stdout: it can contain deployment secrets.
    result = subprocess.run(
        args, stdin=stdin, stdout=subprocess.PIPE if capture else stdout, stderr=subprocess.PIPE, check=False
    )
    if result.returncode:
        raise BackupError(f"{args[0]} operation failed (exit {result.returncode}); see host service state.")
    return result.stdout.decode() if capture else ""


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def exact_image_id(value: str) -> str:
    value = value.strip()
    if re.fullmatch(r"[0-9a-f]{64}", value):
        value = "sha256:" + value
    if not IMAGE_ID.fullmatch(value):
        raise BackupError("Could not identify exact service image.")
    return value


def valid_name(value: object) -> str:
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise BackupError("Invalid project, service or volume name.")
    return value


def validate_volume_tar(path: Path) -> None:
    """Reject unsafe or unsupported file types; archives are still trusted backups only."""
    seen: set[str] = set()
    with tarfile.open(path, "r:") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()):
                raise BackupError("Volume contains an unsupported file, symlink or unsafe archive path.")
            canonical = str(name)
            if canonical in seen or member.mode & (stat.S_ISUID | stat.S_ISGID):
                raise BackupError("Volume contains duplicate or privileged archive entries.")
            seen.add(canonical)
            if canonical == "." and not member.isdir():
                raise BackupError("Invalid volume archive root.")
            if canonical == "postmaster.pid":
                raise BackupError("PostgreSQL was not fully stopped.")
    if "." not in seen:
        raise BackupError("Missing volume archive root.")


def checked_file(path: Path, label: str) -> Path:
    if not path.is_file() or path.is_symlink():
        raise BackupError(f"{label} must be a regular file, not a symlink.")
    return path


class Compose:
    def __init__(self, args: argparse.Namespace):
        self.engine = args.engine
        self.files = [Path(p).absolute() for p in (args.file or ["compose.yaml"])]
        self.env = Path(args.env_file).absolute() if args.env_file else self.files[0].parent / ".env"
        self.command = [self.engine, "compose", "--profile", "*"]
        if args.compose_binary:
            self.command = [args.compose_binary, "--profile", "*"]
        if args.project:
            self.command += ["--project-name", valid_name(args.project)]
        for file in self.files:
            self.command += ["--file", str(checked_file(file, "Compose file"))]
        if args.env_file:
            self.command += ["--env-file", str(checked_file(self.env, "Environment file"))]
        self.config = json.loads(self.call("config", "--format", "json", capture=True))
        self.project = valid_name(self.config["name"])
        self.volumes: dict[str, str] = {}
        for key, definition in self.config.get("volumes", {}).items():
            key = valid_name(key)
            name = valid_name(definition["name"])
            if (
                definition.get("external")
                or definition.get("driver_opts")
                or definition.get("driver", "local") != "local"
                or name != f"{self.project}_{key}"
            ):
                raise BackupError("Only project-owned local named volumes are supported.")
            self.volumes[key] = name
        if "pgdata" not in self.volumes or not {"web", "db"} <= self.config["services"].keys():
            raise BackupError("This does not look like a supported Beacon installation.")
        self.binds: dict[str, Path] = {}
        for service, config in self.config["services"].items():
            for i, mount in enumerate(config.get("volumes", [])):
                if mount["type"] == "volume" and mount.get("source") in self.volumes:
                    continue
                if mount["type"] == "bind" and mount["source"] == "/dev/null":
                    continue
                if mount["type"] != "bind" or not mount.get("read_only"):
                    raise BackupError("Unsupported writable bind or anonymous volume.")
                self.binds[f"{valid_name(service)}-{i}"] = checked_file(
                    Path(mount["source"]), "Read-only bind"
                )

    def call(self, *args: str, **kwargs: object) -> str:
        return run([*self.command, *args], **kwargs)

    def docker(self, *args: str, **kwargs: object) -> str:
        return run([self.engine, *args], **kwargs)

    def images(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for service, spec in self.config["services"].items():
            # Host-admin profiles are included. Their helper image must match as well.
            image = spec.get("image")
            if not isinstance(image, str) or not image:
                raise BackupError("An unnamed service image cannot be recovered exactly.")
            image_id = exact_image_id(
                self.docker("image", "inspect", "--format", "{{.Id}}", image, capture=True)
            )
            result[valid_name(service)] = image_id
        return result

    def attached(self, volume: str) -> bool:
        return bool(self.docker("ps", "--quiet", "--filter", f"volume={volume}", capture=True).strip())

    def exists(self, volume: str) -> bool:
        names = self.docker("volume", "ls", "--format", "{{.Name}}", capture=True).splitlines()
        return volume in names

    def check_stopped(self) -> None:
        if any(self.attached(volume) for volume in self.volumes.values()):
            raise BackupError("A container still has an installation volume open. No snapshot was taken.")

    def maintenance_request(self, image: str, action: str, identifier: str = "") -> dict | None:
        volume = self.volumes.get("maintenance_requests")
        if not volume or not self.exists(volume):
            return None
        # A request is only a bounded marker. The host chooses the executable,
        # destination, image and Compose project. No request-controlled path.
        script = """import fcntl, json, os, sys
from pathlib import Path
from uuid import UUID
from datetime import datetime, UTC, timedelta
p = Path('/requests/request.json')
fd = os.open(p.with_suffix('.lock'), os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
os.fchown(fd, 10001, 10001)
with os.fdopen(fd, 'a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    if sys.argv[1] == 'reset':
        p.unlink(missing_ok=True)
    elif p.exists():
        with p.open('rb') as stream:
            raw = stream.read(1025)
        if len(raw) > 1024:
            sys.exit(1)
        row = json.loads(raw)
        if set(row) != {'id','actor','at'}:
            sys.exit(1)
        identifier = str(UUID(row['id']))
        stamp = datetime.fromisoformat(row['at'])
        if stamp.tzinfo is None or stamp > datetime.now(UTC) + timedelta(minutes=1):
            sys.exit(1)
        if sys.argv[1] == 'clear' and identifier == sys.argv[2]:
            p.unlink()
        elif sys.argv[1] == 'read' and stamp >= datetime.now(UTC) - timedelta(hours=24):
            print(json.dumps({'id': identifier, 'actor': str(UUID(row['actor'])), 'at': stamp.isoformat()}))
"""
        output = self.docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--user",
            "0:0",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "DAC_OVERRIDE",
            "--cap-add",
            "CHOWN",
            "--security-opt",
            "no-new-privileges:true",
            "--volume",
            f"{volume}:/requests:rw",
            "--entrypoint",
            "python",
            image,
            "-c",
            script,
            action,
            identifier,
            capture=True,
        )
        return json.loads(output) if output.strip() else None

    def record_status(self, image: str, status: str) -> None:
        volume = self.volumes.get("maintenance_state")
        if not volume or not self.exists(volume):
            return
        script = """import json, os, sys
from pathlib import Path
p = Path('/state/status.json')
t = p.with_suffix('.new')
t.unlink(missing_ok=True)
with t.open('x') as out:
    json.dump(json.loads(sys.argv[1]), out)
    out.flush()
    os.fsync(out.fileno())
    os.fchmod(out.fileno(), 0o644)
t.replace(p)
"""
        payload = json.dumps({"status": status, "at": dt.datetime.now(dt.UTC).isoformat(), "image": image})
        try:
            self.docker(
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--user",
                "0:0",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "DAC_OVERRIDE",
                "--security-opt",
                "no-new-privileges:true",
                "--volume",
                f"{volume}:/state:rw",
                "--entrypoint",
                "python",
                image,
                "-c",
                script,
                payload,
            )
        except BackupError:
            print("Host operation completed, but Maintenance status could not be updated.", file=sys.stderr)

    def require_restore_image_support(self, image: str) -> None:
        # Exact older, pre-token images remain supported. An experimental image
        # with bearer auth but no quarantine must not be used for cold recovery.
        script = """import importlib.util
if (importlib.util.find_spec('beacon') is not None
        and importlib.util.find_spec('beacon.api_tokens') is not None):
    from beacon.token_restore import MARKER, PENDING, READY
    assert (MARKER, PENDING, READY) == ('.api-token-restore', b'pending\\n', b'ready\\n')
"""
        self.docker(
            "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--log-driver", "none",
            "--entrypoint", "python", image, "-c", script,
        )

    def token_restore_marker(self, image: str, state: str) -> None:
        # The TLS volume is writable by setup and read-only by web. Atomic
        # marker replacement and directory fsync precede any database copying.
        if state not in {"pending", "ready"} or self.attached(self.volumes["tls"]):
            raise BackupError("Cold recovery credential marker cannot be updated.")
        script = """import os, sys, tempfile
from pathlib import Path
parent = Path('/volume')
target = parent / '.api-token-restore'
state = sys.argv[1]
if state == 'ready' and target.read_bytes() != b'pending\\n':
    raise ValueError('Cold recovery marker changed')
fd, path = tempfile.mkstemp(prefix='.api-token-restore-', dir=parent)
with os.fdopen(fd, 'wb') as stream:
    stream.write((state + '\\n').encode('ascii'))
    stream.flush()
    os.fsync(stream.fileno())
os.replace(path, target)
fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
"""
        self.docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--log-driver", "none", "--volume", f"{self.volumes['tls']}:/volume:rw",
            "--entrypoint", "python", image, "-c", script, state,
        )

    def volume_tar(self, volume: str, image: str, path: Path, *, restore: bool = False) -> None:
        if self.attached(volume):
            raise BackupError("Volume is still mounted by a running container.")
        common = [
            "run",
            "--rm",
            "--interactive",
            "--log-driver",
            "none",
            "--network",
            "none",
            "--read-only",
            "--user",
            "0:0",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "DAC_OVERRIDE",
            "--security-opt",
            "no-new-privileges:true",
            "--entrypoint",
            "tar",
        ]
        if restore:
            common += ["--cap-add", "CHOWN", "--cap-add", "FOWNER", "--volume", f"{volume}:/volume:rw"]
            with path.open("rb") as handle:
                self.docker(
                    *common,
                    image,
                    "--extract",
                    "--file=-",
                    "--directory=/volume",
                    "--numeric-owner",
                    stdin=handle,
                )
        else:
            common += ["--volume", f"{volume}:/volume:ro"]
            # External NetBox credentials are installation-scoped secrets. Preserve
            # volume root ownership/mode but never include any contents in recovery
            # archives, even encrypted ciphertext or an abandoned temporary file.
            omit_contents = ("--no-recursion",) if volume == self.volumes.get("netbox_secrets") else ()
            with path.open("xb") as handle:
                self.docker(
                    *common,
                    image,
                    "--create",
                    "--file=-",
                    "--directory=/volume",
                    "--numeric-owner",
                    *omit_contents,
                    ".",
                    stdout=handle,
                )
            validate_volume_tar(path)


def metadata_path(kind: str, key: str) -> str:
    return f"{kind}/{valid_name(key)}" + (".tar" if kind == "volumes" else "")


def make_archive(stage: Path, manifest: dict, output: Path) -> None:
    if output.exists() or output.is_symlink():
        raise BackupError("Output already exists; choose a different filename.")
    manifest_file = stage / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
    archive_path = stage / "snapshot.tar"
    with tarfile.open(archive_path, "w") as archive:
        archive.add(manifest_file, arcname="manifest.json", recursive=False)
        for entry in manifest["files"]:
            archive.add(stage / entry, arcname=entry, recursive=False)
    # Interactive GPG pinentry; no passphrase in argv, environment or logs.
    encrypted = stage / "snapshot.gpg"
    result = subprocess.run(
        [
            "gpg",
            "--symmetric",
            "--cipher-algo",
            "AES256",
            "--compress-algo",
            "none",
            "--output",
            str(encrypted),
            str(archive_path),
        ],
        check=False,
    )
    if result.returncode:
        raise BackupError("Encryption failed; no backup was published.")
    # Exclusive publication even if destination is on another disk.
    created = False
    try:
        with output.open("xb") as dest:
            created = True
            with encrypted.open("rb") as src:
                shutil.copyfileobj(src, dest)
            dest.flush()
            os.fsync(dest.fileno())
    except BaseException:
        if created:
            output.unlink(missing_ok=True)
        raise


def read_archive(source: Path, stage: Path) -> dict:
    source = checked_file(source, "Backup")
    decrypted = stage / "snapshot.tar"
    if subprocess.run(["gpg", "--output", str(decrypted), "--decrypt", str(source)], check=False).returncode:
        raise BackupError("Backup authentication or decryption failed.")
    with tarfile.open(decrypted, "r:") as archive:
        manifest_member = archive.getmember("manifest.json")
        if not manifest_member.isfile() or manifest_member.size > MAX_METADATA:
            raise BackupError("Invalid backup manifest.")
        handle = archive.extractfile(manifest_member)
        if handle is None:
            raise BackupError("Missing backup manifest.")
        manifest = json.load(handle)
        if manifest.get("format") != FORMAT or not isinstance(manifest.get("volumes"), list):
            raise BackupError("Unsupported backup format.")
        uninitialized = manifest.get("uninitialized_volumes")
        if (
            not isinstance(uninitialized, list)
            or set(uninitialized) & set(manifest["volumes"])
            or len(set(uninitialized)) != len(uninitialized)
        ):
            raise BackupError("Invalid uninitialized volume inventory.")
        for key in uninitialized:
            valid_name(key)
        expected = {metadata_path("volumes", key) for key in manifest["volumes"]}
        expected |= {metadata_path("config", key) for key in manifest["config"]}
        expected |= {metadata_path("binds", key) for key in manifest["binds"]}
        files = manifest["files"]
        if not isinstance(files, dict) or set(files) != expected or "pgdata" not in manifest["volumes"]:
            raise BackupError("Invalid backup inventory.")
        if not all(
            isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in files.values()
        ):
            raise BackupError("Invalid archive checksums.")
        seen: set[str] = set()
        for member in archive:
            if not member.isfile() or member.name in seen or member.name not in expected | {"manifest.json"}:
                raise BackupError("Unexpected or unsafe archive entry.")
            seen.add(member.name)
            if member.name == "manifest.json":
                continue
            destination = stage / member.name
            destination.parent.mkdir(exist_ok=True)
            handle = archive.extractfile(member)
            if handle is None:
                raise BackupError("Unreadable archive entry.")
            with destination.open("xb") as output:
                shutil.copyfileobj(handle, output)
            if sha256(destination) != files[member.name]:
                raise BackupError("Backup checksum does not match.")
            if member.name.startswith("volumes/"):
                validate_volume_tar(destination)
        if seen != expected | {"manifest.json"}:
            raise BackupError("Backup is incomplete.")
    if (
        not isinstance(manifest.get("images"), dict)
        or not manifest["images"]
        or not all(isinstance(x, str) and IMAGE_ID.fullmatch(x) for x in manifest["images"].values())
    ):
        raise BackupError("Invalid image compatibility metadata.")
    return manifest


def required_volume_keys(config: dict, running: list[str]) -> set[str]:
    """Volumes of default-enabled services or current optional writers are required."""
    return {
        mount["source"]
        for service, spec in config["services"].items()
        if not spec.get("profiles") or service in running
        for mount in spec.get("volumes", [])
        if mount["type"] == "volume"
    }


def snapshot(compose: Compose, stage: Path, output: Path) -> None:
    if output.exists() or output.is_symlink():
        raise BackupError("Output already exists.")
    images = compose.images()
    running = compose.call("ps", "--services", "--status", "running", capture=True).splitlines()
    if not {"web", "db"} <= set(running):
        raise BackupError("Start and verify the source installation before backing it up.")
    # A moved mutable image tag must not misdescribe the stopped containers.
    for service in running:
        ids = compose.call("ps", "--quiet", service, capture=True).splitlines()
        if (
            len(ids) != 1
            or exact_image_id(compose.docker("inspect", "--format", "{{.Image}}", ids[0], capture=True))
            != images[service]
        ):
            raise BackupError("Current image differs from the running container. Resolve before backup.")
    present = {key for key, volume in compose.volumes.items() if compose.exists(volume)}
    uninitialized = set(compose.volumes) - present
    # Disabled optional profiles (including offline mode) may never have created
    # their volumes. Required or currently mounted volumes must never be omitted.
    mandatory = required_volume_keys(compose.config, running)
    if uninitialized & mandatory or "pgdata" not in present:
        raise BackupError("A required installation volume is missing; recover that volume before backup.")
    manifest: dict = {
        "format": FORMAT,
        "project": compose.project,
        "created_at": dt.datetime.now(dt.UTC).isoformat(),
        "images": images,
        "volumes": sorted(present),
        "uninitialized_volumes": sorted(uninitialized),
        "binds": sorted(compose.binds),
        "config": [],
        "files": {},
    }
    for dirname in ("volumes", "config", "binds"):
        (stage / dirname).mkdir()

    def register(relative: str) -> None:
        manifest["files"][relative] = sha256(stage / relative)

    print("Stopping source installation for a consistent cold snapshot; expect downtime.", flush=True)
    try:
        compose.call("stop", *running)
        compose.check_stopped()
        manifest["created_at"] = dt.datetime.now(dt.UTC).isoformat()
        # Preserve every initialized volume, not a selected database table list.
        for key in sorted(present):
            volume = compose.volumes[key]
            relative = metadata_path("volumes", key)
            compose.volume_tar(volume, images["web"], stage / relative)
            register(relative)
        config_paths = compose.files + ([compose.env] if compose.env.exists() else [])
        for i, path in enumerate(config_paths):
            key = f"{i}-{valid_name(path.name.lstrip('.'))}"
            relative = metadata_path("config", key)
            shutil.copyfile(checked_file(path, "Deployment config"), stage / relative)
            manifest["config"].append(key)
            register(relative)
        for key, path in compose.binds.items():
            relative = metadata_path("binds", key)
            shutil.copyfile(path, stage / relative)
            register(relative)
        compose.check_stopped()
        if {key for key, volume in compose.volumes.items() if compose.exists(volume)} != present:
            raise BackupError(
                "Volume inventory changed during backup; retry with exclusive deployment control."
            )
    finally:
        # Never create containers or run setup while recovering from a failed backup.
        compose.call("start", *running)
    make_archive(stage, manifest, output)
    compose.record_status(images["web"], "backup_saved")
    print(f"Encrypted snapshot written: {output}")
    print("Restore drill still required; record RPO/RTO and retain a protected off-host copy.")


def restore(compose: Compose, stage: Path, manifest: dict, confirm: str) -> None:
    if compose.project != confirm or compose.project == manifest["project"]:
        raise BackupError("Confirmation must name a new project distinct from the source.")
    if (
        set(compose.volumes) != set(manifest["volumes"]) | set(manifest["uninitialized_volumes"])
        or compose.images() != manifest["images"]
    ):
        raise BackupError("Compose volumes or exact service images differ from the backup.")
    if required_volume_keys(compose.config, []) & set(manifest["uninitialized_volumes"]):
        raise BackupError(
            "Target enables a service with an absent backup volume; match the source profiles first."
        )
    if set(compose.binds) != set(manifest["binds"]) or any(
        sha256(path) != manifest["files"][metadata_path("binds", key)] for key, path in compose.binds.items()
    ):
        raise BackupError(
            "Required bind-mounted secrets/configuration differ; recover them separately first."
        )
    if compose.call("ps", "--all", "--quiet", capture=True).strip() or any(
        compose.exists(v) for v in compose.volumes.values()
    ):
        raise BackupError("Target contains existing containers or volumes. In-place restore is forbidden.")
    if "tls" not in manifest["volumes"]:
        raise BackupError("Required TLS recovery volume missing.")
    image = manifest["images"]["web"]
    compose.require_restore_image_support(image)
    # Never delete anything on failure. A partially populated target cannot be
    # retried silently; choose another new project or manually review its volumes.
    for key in ["tls", *(key for key in manifest["volumes"] if key != "tls")]:
        volume = compose.volumes[key]
        if compose.exists(volume):
            raise BackupError("A target volume appeared during restore.")
        compose.docker(
            "volume",
            "create",
            "--label",
            f"com.docker.compose.project={compose.project}",
            "--label",
            f"com.docker.compose.volume={key}",
            volume,
            capture=True,
        )
        compose.volume_tar(
            volume, image, stage / metadata_path("volumes", key), restore=True
        )
        if key == "tls":
            compose.token_restore_marker(image, "pending")
    compose.maintenance_request(manifest["images"]["web"], "reset")
    compose.record_status(manifest["images"]["web"], "restored")
    compose.token_restore_marker(image, "ready")
    print("Snapshot restored into new, stopped project. No containers were started.")
    print("Block all integration egress and use a distinct HTTPS address before validation.")
    print("Verify readiness, Operator sign-in, credentials, data/schema and TLS before cutover.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", help="Compose project name")
    parser.add_argument("--file", "-f", action="append", help="Compose file; repeat for overlays")
    parser.add_argument("--env-file", help="Explicit Compose environment file")
    parser.add_argument("--engine", default="docker", choices=("docker", "podman"))
    parser.add_argument("--compose-binary", help="Optional standalone Compose executable")
    parser.add_argument("action", choices=("backup", "fulfill", "verify", "recover-config", "restore"))
    parser.add_argument("archive", type=Path)
    parser.add_argument("--destination", type=Path, help="New directory for recover-config")
    parser.add_argument(
        "--confirm-new-project", help="Explicit restore confirmation: exact target project name"
    )
    args = parser.parse_args()
    os.umask(0o077)
    try:
        # The staging directory holds plaintext. TMPDIR may be set to protected,
        # encrypted host storage for the duration of this operation.
        with tempfile.TemporaryDirectory(prefix="beacon-backup-") as temporary:
            stage = Path(temporary)
            if args.action in {"backup", "fulfill"}:
                compose = Compose(args)
                # Coordinate host operations using the deployment directory; never
                # lock a running service's volume or share the Docker socket.
                lock_path = compose.files[0].parent / ".beacon-backup.lock"
                with lock_path.open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    image = compose.images()["web"]
                    request = compose.maintenance_request(image, "read") if args.action == "fulfill" else None
                    if args.action == "fulfill" and request is None:
                        raise BackupError(
                            "No valid pending Operator backup request (requests expire after 24 hours)."
                        )
                    try:
                        snapshot(compose, stage, args.archive.absolute())
                    except BaseException:
                        compose.record_status(image, "backup_failed")
                        raise
                    if request is not None:
                        compose.maintenance_request(image, "clear", request["id"])
            else:
                manifest = read_archive(args.archive.absolute(), stage)
                if args.action == "verify":
                    print(
                        f"Archive authenticated; checksums verified. Created {manifest['created_at']}. "
                        f"{len(manifest['volumes'])} volumes. "
                        "Boot compatibility still requires a restore drill."
                    )
                elif args.action == "recover-config":
                    if not args.destination:
                        raise BackupError("Specify --destination with a new private directory.")
                    args.destination.mkdir(mode=0o700)
                    for group in ("config", "binds"):
                        if (stage / group).exists():
                            shutil.copytree(stage / group, args.destination / group)
                    print(
                        "Recovered private configuration. Review before constructing the new Compose project."
                    )
                elif not args.confirm_new_project:
                    raise BackupError("Supply --confirm-new-project with the exact target project name.")
                else:
                    restore(Compose(args), stage, manifest, args.confirm_new_project)
    except (BackupError, OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        # Do not echo arbitrary JSON, filenames or archive contents from exceptions.
        print(
            str(exc)
            if isinstance(exc, BackupError)
            else "Backup operation failed; review the protected host state.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
