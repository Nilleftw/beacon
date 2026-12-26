"""Filesystem, lock, and secret handling of the private offline CLI."""

import io
import json
from unittest.mock import Mock
from uuid import uuid4

import pytest

from beacon.local_auth import LocalAuthSettings
from tools import bootstrap_cutover as cli
from tools.bootstrap_cutover_host import HostCutoverUnavailable, Observation


def test_project_lock_refuses_second_controller(tmp_path):
    with cli._project_lock(tmp_path):
        with pytest.raises(HostCutoverUnavailable, match="Another cutover"):
            with cli._project_lock(tmp_path):
                pytest.fail("overlapping maintenance was admitted")


def test_archive_requires_protected_file_and_stable_digest(tmp_path):
    archive = tmp_path / "synthetic.dump"
    archive.write_bytes(b"synthetic fixture")
    archive.chmod(0o644)
    with pytest.raises(HostCutoverUnavailable, match="protected"):
        with cli._archive(archive):
            pytest.fail("world-readable backup was accepted")
    archive.chmod(0o600)
    with cli._archive(archive) as (stream, digest):
        assert stream.read() == b"synthetic fixture"
        assert len(digest) == 64


def test_passwords_reject_a_pipe(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("Never read passwords from a plain pipe."))
    with pytest.raises(HostCutoverUnavailable, match="interactive"):
        cli._passwords()


def test_owner_helper_passes_sensitive_inputs_only_through_unlogged_stdin(monkeypatch, capsys):
    process = Mock(return_value="")
    cleanup = Mock()
    monkeypatch.setattr(cli, "_quiet", process)
    monkeypatch.setattr(cli, "_discard", cleanup)
    engine = Mock()
    old_hash = "synthetic-old-hash"
    old = LocalAuthSettings("https://synthetic.example.test", "", "operator", old_hash, uuid4(), uuid4())
    owner_password = "synthetic-owner-db-password-not-for-the-command-line"
    old_password = "synthetic-old-password-not-for-the-command-line"
    new_password = "synthetic-new-password-not-for-the-command-line"
    cli._owner(
        engine,
        Observation("disposable-db", "disposable-web", "disposable-db-only"),
        old,
        {"BEACON_RUNTIME_OWNER_DB_PASSWORD": owner_password},
        mode="local",
        operation="prepare",
        image="sha256:" + "a" * 64,
        backup_id=uuid4(),
        passwords=(old_password, new_password),
    )
    args = " ".join(process.call_args.args[1])
    for secret in (old_hash, owner_password, old_password, new_password):
        assert secret not in args
    payload = json.loads(process.call_args.kwargs["data"])
    assert payload["current_password"] == old_password
    assert payload["new_password"] == new_password
    assert payload["database_password"] == owner_password
    assert capsys.readouterr() == ("", "")
    cleanup.assert_called_once()
