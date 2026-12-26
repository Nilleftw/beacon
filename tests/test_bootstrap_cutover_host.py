"""Private projection adapter file safety with synthetic config only."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

from beacon.bootstrap_credential import CutoverPlan
from beacon.local_auth import LocalAuthSettings, hash_password
from tools import bootstrap_cutover_host as host


def _private(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(0o600)


def _fixture(tmp_path, layout):
    old = LocalAuthSettings(
        "https://synthetic.example.test",
        "synthetic-only" * 4,
        "operator",
        hash_password("synthetic-original-password"),
        uuid4(),
        uuid4(),
    )
    plan = CutoverPlan(hash_password("synthetic-marker-password-that-will-not-be-used"))
    env = tmp_path / ".env"
    fields = {
        "BEACON_RUNTIME_OPERATOR_HASH": old.password_hash,
        "BEACON_RUNTIME_OPERATOR_ID": str(old.principal_id),
        "BEACON_RUNTIME_TENANT_ID": str(old.customer_tenant_id),
    }
    if layout == "source":
        _private(env, "\n".join(f"{key}='{value}'" for key, value in fields.items()) + "\nUNRELATED=keep\n")
        observation = host.Observation("database", "web-before", "database-net")
    else:
        _private(env, "UNRELATED=keep\n")
        master, web = tmp_path / "master", tmp_path / "web"
        for folder, name in ((master, "installation.json"), (web, "service.json")):
            folder.mkdir(mode=0o700)
            _private(folder / name, json.dumps(fields | {"UNRELATED": "keep"}))
        observation = host.Observation("database", "web-before", "database-net", master, web)
    engine = Mock(spec=host.LocalCompose)
    engine.scope = host.Scope("synthetic", tmp_path, (tmp_path / "compose.yaml",), layout)
    engine.observe.return_value = observation
    return engine, old, plan, observation, env


@pytest.mark.parametrize("layout", ["source", "prebuilt"])
def test_adapter_requires_fresh_stopped_projection_and_preserves_other_settings(tmp_path, layout):
    engine, local, plan, original, env = _fixture(tmp_path, layout)
    backup = uuid4()
    before = host.stage_projections(
        engine, local, plan, mode="local", backup_id=backup, maintenance_confirmed=True
    )
    assert before == original
    engine.require_pending.assert_called_once_with(before, local, plan, mode="local", backup_id=backup)
    assert "UNRELATED=keep" in env.read_text()
    with pytest.raises(host.HostCutoverUnavailable, match="Recreate"):
        host.verify_stopped_projection(
            engine, local, plan, before, mode="local", backup_id=backup, maintenance_confirmed=True
        )
    engine.observe.return_value = host.Observation(
        original.database_id,
        "web-fresh",
        original.network,
        original.master_dir,
        original.web_dir,
    )
    after = host.verify_stopped_projection(
        engine, local, plan, before, mode="local", backup_id=backup, maintenance_confirmed=True
    )
    assert after.web_id == "web-fresh"
    engine.verify_web_env.assert_called_once()
    expected = engine.verify_web_env.call_args.args[1]
    assert expected[host.FLAG] == "1"
    if layout == "source":
        assert expected["BEACON_RUNTIME_OPERATOR_HASH"] == plan.marker
    else:
        assert "BEACON_RUNTIME_OPERATOR_HASH" not in expected


def test_partial_prebuilt_change_is_resumable_but_fresh_projection_not_accepted(tmp_path, monkeypatch):
    engine, local, plan, original, env = _fixture(tmp_path, "prebuilt")
    backup = uuid4()
    write = host._replace

    def fail_projection(path, old, new):
        if path.name == "service.json":
            raise host.HostCutoverUnavailable("synthetic interrupted write")
        write(path, old, new)

    monkeypatch.setattr(host, "_replace", fail_projection)
    with pytest.raises(host.HostCutoverUnavailable, match="interrupted"):
        host.stage_projections(
            engine, local, plan, mode="hybrid", backup_id=backup, maintenance_confirmed=True
        )
    assert host.FLAG not in env.read_text()
    assert original.master_dir and original.web_dir
    assert (
        json.loads((original.master_dir / "installation.json").read_text())["BEACON_RUNTIME_OPERATOR_HASH"]
        == plan.marker
    )
    assert (
        json.loads((original.web_dir / "service.json").read_text())["BEACON_RUNTIME_OPERATOR_HASH"]
        == local.password_hash
    )
    monkeypatch.setattr(host, "_replace", write)
    assert (
        host.stage_projections(
            engine, local, plan, mode="hybrid", backup_id=backup, maintenance_confirmed=True
        )
        == original
    )
    assert (
        json.loads((original.web_dir / "service.json").read_text())["BEACON_RUNTIME_OPERATOR_HASH"]
        == plan.marker
    )


def test_tampered_config_or_missing_pending_does_not_write(tmp_path):
    engine, local, plan, _, env = _fixture(tmp_path, "source")
    initial = env.read_text()
    env.chmod(0o644)
    with pytest.raises(host.HostCutoverUnavailable, match="protected"):
        host.stage_projections(
            engine, local, plan, mode="local", backup_id=uuid4(), maintenance_confirmed=True
        )
    env.chmod(0o600)
    engine.require_pending.side_effect = host.HostCutoverUnavailable("No pending owner state")
    with pytest.raises(host.HostCutoverUnavailable, match="pending"):
        host.stage_projections(
            engine, local, plan, mode="local", backup_id=uuid4(), maintenance_confirmed=True
        )
    assert env.read_text() == initial
