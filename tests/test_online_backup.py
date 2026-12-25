import threading
import time
from uuid import uuid4

import pytest
import yaml
from cryptography.exceptions import InvalidTag

from tools.online_backup import IDS, Worker, pack, settings, unpack

PASSWORD = "synthetic-only-password"
IDENTITIES = {k: str(uuid4()) for k in IDS}


def test_authenticated_package():
    parts = {"database.dump": b"PGDMP-synthetic-private-value"}
    blob = pack(parts, "database", IDENTITIES, PASSWORD)
    assert b"synthetic-private-value" not in blob
    assert unpack(blob, PASSWORD) == (IDENTITIES, parts)
    with pytest.raises(InvalidTag):
        unpack(blob, PASSWORD + "x")
    with pytest.raises(InvalidTag):
        unpack(blob[:-1] + bytes([blob[-1] ^ 1]), PASSWORD)
    with pytest.raises(ValueError):
        unpack(pack({**parts, "../outside": b"bad"}, "full", IDENTITIES, PASSWORD), PASSWORD)


def test_job_lifecycle(tmp_path):
    actor, other, job = (str(uuid4()) for _ in range(3))
    gate = threading.Event()

    def dump(config, stop):
        assert gate.wait(5)
        return b"PGDMP-synthetic"

    worker = Worker(IDENTITIES, tmp_path, dump)

    def start():
        return worker.handle("start", actor, job, "database", PASSWORD)["status"]

    def wait(status):
        for _ in range(500):
            if worker.handle("status", actor)["status"] == status:
                return
            time.sleep(0.01)
        pytest.fail(status)

    assert start() == "running"
    assert start() == "conflict"
    assert worker.handle("status", other) == {"status": "busy"}
    assert worker.handle("cancel", other, job)["status"] == "conflict"
    worker.handle("cancel", actor, job)
    gate.set()
    wait("cancelled")
    assert worker.output is None
    start()
    wait("ready")
    assert worker.handle("download", other, job)["status"] == "conflict"
    worker.expiry = 0
    assert worker.handle("download", actor, job)["status"] == "conflict"
    assert worker.output is None
    start()
    wait("ready")
    assert unpack(worker.handle("download", actor, job), PASSWORD)[0] == IDENTITIES
    assert worker.handle("download", actor, job)["status"] == "conflict"
    worker.handle("start", actor, job, "full", PASSWORD)
    wait("failed")
    assert worker.output is None


def test_reject_symlink(tmp_path):
    (tmp_path / "smtp-settings").mkdir()
    (tmp_path / "smtp-settings/settings.json").symlink_to(tmp_path / "outside")
    with pytest.raises(OSError):
        settings(tmp_path)


def test_backup_service_boundary():
    from pathlib import Path

    services = yaml.safe_load(Path("deploy/compose/compose.yaml").read_text())["services"]
    worker = services["backup"]
    assert worker["networks"] == ["database"] and worker["read_only"]
    assert worker["cap_drop"] == ["ALL"] and "ports" not in worker
    assert {v.split(":")[0] for v in worker["volumes"]} == {
        "backup_config",
        "backup_socket",
        "tls",
        "smtp_settings",
        "entra_settings",
        "entra_graph_settings",
        "checker_control",
        "checker_credentials",
    }
    assert all(v.endswith(":ro") or v.startswith("backup_socket:") for v in worker["volumes"])
    assert not any(
        v.startswith(("backup_config:", "bootstrap_config:", "setup_config:"))
        for v in services["web"]["volumes"]
    )
    assert services["recover"]["profiles"] == ["host-admin"]
    assert services["recover"]["networks"] == ["database"]
