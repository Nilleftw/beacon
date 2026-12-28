"""Synthetic local bare Git tests; no network access is required."""

from __future__ import annotations

import os
import subprocess

import pytest

from beacon import cve_git_reader
from beacon.cve_git_cache import CONFIG

OLD = "CVE-2026-1234"
NEW = "CVE-2026-1235"
REMOVED = "CVE-2026-1236"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args],
                                   stderr=subprocess.DEVNULL).decode().strip()


@pytest.fixture
def bare(tmp_path):
    working = tmp_path / "work"
    working.mkdir()
    git(working, "init", "--object-format=sha1")
    git(working, "config", "user.name", "Synthetic test")
    git(working, "config", "user.email", "synthetic@example.test")
    cves = working / "cves/2026/1xxx"
    cves.mkdir(parents=True)
    (cves / f"{OLD}.json").write_bytes(b"old")
    (cves / f"{REMOVED}.json").write_bytes(b"removed")
    post = working / "cves/deltaLog.json"
    post.write_bytes(b"metadata")
    git(working, "add", "--all")
    git(working, "commit", "-m", "initial")
    old = git(working, "rev-parse", "HEAD")
    (cves / f"{OLD}.json").write_bytes(b"changed")
    (cves / f"{NEW}.json").write_bytes(b"added")
    (cves / f"{REMOVED}.json").unlink()
    post.write_bytes(b"new metadata")
    git(working, "add", "--all")
    git(working, "commit", "-m", "next day")
    new = git(working, "rev-parse", "HEAD")
    repo = tmp_path / "bare.git"
    git(working, "clone", "--bare", str(working), str(repo))
    (repo / "config").write_text(CONFIG)
    return repo, working, cves, old, new


def test_exact_tree_and_incremental_replay(bare):
    repo, _, _, old, new = bare
    assert cve_git_reader.can_replay_delta(repo, old, new)
    assert not cve_git_reader.can_replay_delta(repo, new, old)
    assert not cve_git_reader.can_replay_delta(repo, "1" * 40, new)
    assert dict((cve, raw) for raw, cve in cve_git_reader.iter_git_records(repo, old)) == {
        OLD: b"old", REMOVED: b"removed",
    }
    assert dict((cve, raw) for raw, cve in cve_git_reader.iter_git_records(repo, new, old)) == {
        OLD: b"changed", NEW: b"added", REMOVED: None,
    }
    assert dict((cve, raw) for raw, cve in cve_git_reader.iter_git_records(repo, new)) == {
        OLD: b"changed", NEW: b"added",
    }


@pytest.mark.parametrize("bad", ["cves/2025/1xxx/CVE-2026-1235.json", "cves/2026/2xxx/CVE-2026-1235.json",
                                 "cves/2026/1xxx/bogus.json"])
def test_rejects_noncanonical_paths_and_type_changes(bare, bad):
    repo, working, _, _, _ = bare
    path = working / bad
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("unexpected")
    git(working, "add", "--all")
    git(working, "commit", "-m", "bad path")
    new = git(working, "rev-parse", "HEAD")
    git(working, "push", str(repo), "HEAD:refs/heads/changed")
    with pytest.raises(ValueError, match="Unexpected CVE Git tree path"):
        list(cve_git_reader.iter_git_records(repo, new))


def test_rejects_symlink_as_record(bare):
    repo, working, cves, _, old = bare
    path = cves / f"{OLD}.json"
    path.unlink()
    os.symlink("synthetic-target", path)
    git(working, "add", "--all")
    git(working, "commit", "-m", "unexpected type")
    new = git(working, "rev-parse", "HEAD")
    git(working, "push", str(repo), "HEAD:refs/heads/changed")
    with pytest.raises(ValueError):
        list(cve_git_reader.iter_git_records(repo, new, old))


def test_bounded_blob_and_identity_verification(bare, monkeypatch):
    repo, _, _, _, new = bare
    monkeypatch.setattr(cve_git_reader, "MAX_RECORD", 1)
    with pytest.raises(ValueError, match="size limit"):
        list(cve_git_reader.iter_git_records(repo, new))
    monkeypatch.setattr(cve_git_reader, "MAX_RECORD", 8_000_000)
    real_hash = cve_git_reader.hashlib.sha1
    monkeypatch.setattr(cve_git_reader.hashlib, "sha1", lambda *_a, **_kw: real_hash(b"synthetic wrong blob"))
    with pytest.raises(ValueError, match="identity mismatch"):
        list(cve_git_reader.iter_git_records(repo, new))
