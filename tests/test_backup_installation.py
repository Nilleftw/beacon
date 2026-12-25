import io
import json
import tarfile
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from fortiwatch.maintenance_status import maintenance_status, pending_request, request_lock, write_request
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
