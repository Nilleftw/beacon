import io
import json
import tarfile
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from beacon.maintenance_status import maintenance_status, pending_request, request_lock, write_request
from tools.backup_installation import BackupError, exact_image_id, required_volume_keys, validate_volume_tar


def make_volume(path, name, kind=tarfile.REGTYPE):
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo(".")
        entry.type = tarfile.DIRTYPE
        archive.addfile(entry)
        entry = tarfile.TarInfo(name)
        entry.type = kind
        if kind == tarfile.REGTYPE:
            entry.size = 3
            archive.addfile(entry, io.BytesIO(b"abc"))
        else:
            entry.linkname = "outside"
            archive.addfile(entry)


def test_volume_archive_requires_safe_regular_files(tmp_path):
    path = tmp_path / "volume.tar"
    make_volume(path, "./pgdata")
    validate_volume_tar(path)
    for name, kind in [
        ("../outside", tarfile.REGTYPE),
        ("/outside", tarfile.REGTYPE),
        ("./postmaster.pid", tarfile.REGTYPE),
        ("link", tarfile.SYMTYPE),
        ("link", tarfile.LNKTYPE),
    ]:
        make_volume(path, name, kind)
        with pytest.raises(BackupError):
            validate_volume_tar(path)


def test_request_has_only_fixed_fields_and_expiry(tmp_path):
    identifier, actor = uuid4(), uuid4()
    with request_lock(tmp_path):
        write_request(tmp_path, identifier, actor)
        found = pending_request(tmp_path)
        assert found["id"] == str(identifier) and not found["expired"]
        assert found["actor"] == str(actor)
    path = tmp_path / "request.json"
    row = json.loads(path.read_text())
    row["at"] = (datetime.now(UTC) - timedelta(hours=25)).isoformat()
    path.write_text(json.dumps(row))
    assert pending_request(tmp_path)["expired"]
    row["command"] = "not allowed"
    path.write_text(json.dumps(row))
    with pytest.raises(ValueError):
        pending_request(tmp_path)


def test_status_does_not_expose_host_fields(tmp_path):
    assert maintenance_status(None)["available"] is False
    assert maintenance_status(tmp_path)["last_operation"] is None
    path = tmp_path / "status.json"
    path.write_text(
        json.dumps(
            {
                "status": "backup_saved",
                "at": datetime.now(UTC).isoformat(),
                "image": "sha256:" + "0" * 64,
                "secret": "private",
            }
        )
    )
    result = maintenance_status(tmp_path)
    assert result["available"] and result["last_operation"]["status"] == "backup_saved"
    assert "secret" not in result["last_operation"]
    assert exact_image_id("a" * 64) == "sha256:" + "a" * 64


def test_required_volumes_include_optional_running_writers_and_default_services():
    def mount(name):
        return {"type": "volume", "source": name}

    config = {
        "services": {
            "db": {"volumes": [mount("pgdata")]},
            "web": {"volumes": [mount("config")]},
            "smtp": {"profiles": ["smtp"], "volumes": [mount("mail")]},
        }
    }
    assert required_volume_keys(config, []) == {"pgdata", "config"}
    assert required_volume_keys(config, ["web", "smtp"]) == {"pgdata", "config", "mail"}


def test_cold_restore_marker_blocks_bearer_and_setup(tmp_path, monkeypatch):
    from fastapi import HTTPException

    from beacon import api_tokens, token_restore

    monkeypatch.setattr(token_restore, "TLS_DIRECTORY", tmp_path)
    assert token_restore.marker_state() is None
    assert not token_restore.require_setup_ready(tmp_path)
    marker = tmp_path / token_restore.MARKER
    for value in (token_restore.PENDING, b"garbled", b"", b"ready\nextra"):
        marker.write_bytes(value)
        with pytest.raises(HTTPException) as exc:
            api_tokens.require_recovery_complete()
        assert exc.value.status_code == 503
        with pytest.raises(ValueError):
            token_restore.require_setup_ready(tmp_path)
    marker.write_bytes(token_restore.READY)
    with pytest.raises(HTTPException):
        api_tokens.require_recovery_complete()
    assert token_restore.require_setup_ready(tmp_path)
    token_restore.clear_ready_marker(tmp_path)
    api_tokens.require_recovery_complete()
    assert not marker.exists()


@pytest.mark.parametrize("fail_at", [None, "pgdata", "other"])
def test_restore_marks_tls_before_database_copy(tmp_path, fail_at):
    from tools.backup_installation import restore

    class FakeCompose:
        project = "target"
        volumes = {key: f"target_{key}" for key in ("pgdata", "other", "tls")}
        config = {"services": {}}
        binds = {}

        def __init__(self):
            self.events = []
            self.created = set()

        def call(self, *args, **kwargs):
            return ""

        def images(self):
            return {"web": "image"}

        def exists(self, volume):
            return volume in self.created

        def require_restore_image_support(self, image):
            self.events.append(("support", image))

        def docker(self, *args, **kw):
            self.created.add(args[-1])
            return ""

        def volume_tar(self, volume, image, path, *, restore=False):
            self.events.append(("copy", volume))
            if volume == f"target_{fail_at}":
                raise BackupError("injected interrupt")

        def token_restore_marker(self, image, state):
            self.events.append(("marker", state))

        def maintenance_request(self, *args):
            pass

        def record_status(self, *args):
            pass

    compose = FakeCompose()
    manifest = {
        "project": "original", "volumes": ["pgdata", "other", "tls"],
        "uninitialized_volumes": [], "images": {"web": "image"}, "binds": {}, "files": {},
    }
    if fail_at:
        with pytest.raises(BackupError, match="injected"):
            restore(compose, tmp_path, manifest, "target")
    else:
        restore(compose, tmp_path, manifest, "target")
    assert compose.events[:4] == [
        ("support", "image"), ("copy", "target_tls"), ("marker", "pending"), ("copy", "target_pgdata"),
    ]
    assert (("marker", "ready") in compose.events) == (fail_at is None)


def test_cold_restore_marker_script_is_atomic_and_uses_actual_bytes(tmp_path, monkeypatch):
    import subprocess
    import sys

    from tools.backup_installation import Compose

    class FakeCompose:
        volumes = {"tls": "test_tls"}

        def attached(self, volume):
            return False

        def docker(self, *args):
            script = args[-2].replace("Path('/volume')", f"Path({str(tmp_path)!r})")
            subprocess.run([sys.executable, "-c", script, args[-1]], check=True)

    compose = FakeCompose()
    Compose.token_restore_marker(compose, "image", "pending")
    marker = tmp_path / ".api-token-restore"
    assert marker.read_bytes() == b"pending\n"
    Compose.token_restore_marker(compose, "image", "ready")
    assert marker.read_bytes() == b"ready\n"
    assert list(tmp_path.iterdir()) == [marker]
