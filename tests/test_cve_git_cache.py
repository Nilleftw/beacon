"""Synthetic official Git transport/cache lifecycle without any network."""

from __future__ import annotations

import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from beacon import cve_git_cache as git
from beacon.cve_archive import ArchivePaused, Gate


def local(repo: Path, *args: str, at: datetime | None = None) -> str:
    env = os.environ.copy()
    if at:
        env.update(GIT_AUTHOR_DATE=at.isoformat(), GIT_COMMITTER_DATE=at.isoformat())
    return subprocess.check_output(
        ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        env=env,
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()


class SyntheticCache(git.GitCache):
    """The only place file transport is permitted: controlled synthetic tests."""

    def __init__(self, directory: Path, upstream: Path):
        super().__init__(directory)
        self.upstream = upstream
        self.fetches: list[tuple[str, str | None]] = []
        self.fail = False
        self.advertised: str | None = None

    def _advertised(self, gate: Gate) -> str:
        gate.check(force=True)
        if self.fail:
            raise git.GitFailure("transport")
        return self.advertised or local(self.upstream, "rev-parse", "HEAD")

    def _fetch(self, repo: Path, revision: str, gate: Gate, *, since: str | None = None) -> None:
        self.fetches.append((revision, since))
        depth = ["--depth=1"] if since is None else ["--shallow-since=" + since]
        args = [
            "-c",
            "protocol.file.allow=always",
            "fetch",
            "--keep",
            "--no-tags",
            *depth,
            self.upstream.as_uri(),
            "+" + revision + ":" + git.STAGED,
        ]
        git.git_command(repo, args, gate=gate, timeout=30, monitor=True, output_limit=4096)
        assert git._oid(git.git_command(repo, ["rev-parse", git.STAGED])) == revision


@pytest.fixture
def origin(tmp_path: Path):
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    local(upstream, "init", "-b", "main")
    path = upstream / "cves/2026/1xxx/CVE-2026-1000.json"
    path.parent.mkdir(parents=True)
    at = (datetime.now(UTC) - timedelta(days=1)).replace(hour=23, minute=0, second=0, microsecond=0)
    # Ensure spanning yesterday/today even near midnight.
    next_at = min(at + timedelta(hours=2), datetime.now(UTC) - timedelta(seconds=5))
    path.write_text('{"old":1}')
    local(upstream, "add", ".")
    local(upstream, "commit", "-m", "old", at=at)
    old = local(upstream, "rev-parse", "HEAD")
    return upstream, path, old, next_at


def append(origin):
    upstream, path, _, at = origin
    path.write_text('{"new":2}')
    local(upstream, "add", ".")
    local(upstream, "commit", "-m", "new", at=at)
    return local(upstream, "rev-parse", "HEAD")


def test_first_fetch_and_day_crossing_incremental_restart_and_pause(tmp_path, origin):
    upstream, _, old, _ = origin
    directory = tmp_path / "cache"
    cache = SyntheticCache(directory, upstream)
    with pytest.raises(ArchivePaused):
        cache.refresh(lambda: False)
    assert not directory.exists()
    initial = cache.refresh(lambda: True)
    assert initial.commit == old and cache.fetches == [(old, None)]
    revision = append(origin)
    second = cache.refresh(lambda: True)
    assert second.commit == revision and initial.repo == second.repo
    assert cache.fetches[-1][1] is not None
    assert git.git_command(directory / second.repo, ["merge-base", "--is-ancestor", old, revision]) == b""
    assert cache.refresh(lambda: True) == second and len(cache.fetches) == 2
    restarted = SyntheticCache(directory, upstream)
    assert restarted.refresh(lambda: True) == second and not restarted.fetches
    with git.git_snapshot_reader(directory) as actual:
        assert actual == (directory / second.repo, second)
    with pytest.raises(ArchivePaused):
        restarted.refresh(lambda: False)
    assert git.load_git_manifest(directory) == second


def test_transport_failure_and_rollback_preserve_verified_cache(tmp_path, origin):
    upstream, _, old, _ = origin
    directory = tmp_path / "cache"
    cache = SyntheticCache(directory, upstream)
    cache.refresh(lambda: True)
    revision = append(origin)
    saved = cache.refresh(lambda: True)
    assert saved.commit == revision
    manifest = (directory / "git-manifest.json").read_bytes()
    cache.fail = True
    with pytest.raises(git.GitFailure, match="transport"):
        cache.refresh(lambda: True)
    cache.fail = False
    cache.advertised = old
    with pytest.raises(git.GitFailure, match="continuity"):
        cache.refresh(lambda: True)
    assert (directory / "git-manifest.json").read_bytes() == manifest
    assert list(directory.glob("git-cache-*")) == [directory / saved.repo]
    with git.git_snapshot_reader(directory) as actual:
        assert actual == (directory / saved.repo, saved)


def test_explicit_recovery_and_local_corruption_and_missing_cache(tmp_path, origin):
    upstream, _, old, _ = origin
    directory = tmp_path / "cache"
    cache = SyntheticCache(directory, upstream)
    initial = cache.refresh(lambda: True)
    replaced = cache.refresh(lambda: True, force=True)
    assert initial.repo != replaced.repo and replaced.commit == old
    assert not (directory / initial.repo).exists()
    (directory / replaced.repo / "config").write_text(git.CONFIG + "[include]\n path=/arbitrary\n")
    repaired = cache.refresh(lambda: True)
    assert repaired.repo != replaced.repo and repaired.commit == old
    (directory / "git-manifest.json").unlink()
    recovered = cache.refresh(lambda: True, prior=repaired)
    assert recovered.commit == old
    with git.git_snapshot_reader(directory) as actual:
        assert actual == (directory / recovered.repo, recovered)


def test_non_fast_forward_newer_commit_uses_full_replacement(tmp_path, origin):
    upstream, path, old, at = origin
    directory = tmp_path / "cache"
    cache = SyntheticCache(directory, upstream)
    initial = cache.refresh(lambda: True)
    append(origin)
    saved = cache.refresh(lambda: True)
    local(upstream, "reset", "--hard", old)
    path.write_text('{"rewritten":3}')
    local(upstream, "add", ".")
    local(upstream, "commit", "-m", "rewritten", at=at + timedelta(seconds=1))
    rewritten = cache.refresh(lambda: True)
    assert rewritten.repo != saved.repo and rewritten.repo != initial.repo
    assert rewritten.commit == local(upstream, "rev-parse", "HEAD")
    assert cache.fetches[-1][1] is None


def test_safe_pruning_retains_enabled_cursor_and_active_snapshot(tmp_path, origin, monkeypatch):
    upstream, _, old, _ = origin
    cache = SyntheticCache(tmp_path / "cache", upstream)
    first = cache.refresh(lambda: True)
    revision = append(origin)
    second = cache.refresh(lambda: True)
    monkeypatch.setattr(git, "SOFT_LIMIT", 0)
    assert cache.refresh(lambda: True, cursors=[old]) == second
    repo = cache.directory / second.repo
    assert git._oid(git.git_command(repo, ["rev-parse", git.ACTIVE])) == revision
    assert git._oid(git.git_command(repo, ["rev-parse", "refs/beacon/cursors/0"])) == old
    assert first.repo == second.repo
    with git.git_snapshot_reader(cache.directory) as actual:
        assert actual == (repo, second)


def test_legacy_zip_preserved_until_verified_git_replacement(tmp_path, origin, monkeypatch):
    from beacon.cve_archive import Snapshot

    upstream, _, _, _ = origin
    directory = tmp_path / "cache"
    cache = SyntheticCache(directory, upstream)
    directory.mkdir()
    old = Snapshot("cve_2026-12-28_0100Z", "2026-12-28T01:00:00Z", "a" * 64, "b" * 64, 1, "c" * 64, 1)
    import json
    from dataclasses import asdict

    (directory / "manifest.json").write_text(json.dumps(asdict(old)))
    (directory / old.baseline_name).write_bytes(b"a")
    (directory / old.delta_name).write_bytes(b"b")
    cache.fail = True
    with pytest.raises(git.GitFailure):
        cache.refresh(lambda: True)
    assert (directory / old.baseline_name).exists()
    cache.fail = False
    cache.refresh(lambda: True)
    assert not (directory / old.baseline_name).exists()
    assert not (directory / old.delta_name).exists()
    assert not (directory / "manifest.json").exists()


def test_git_env_excludes_user_configuration_credentials_and_non_https(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "url.file:///evil.insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
    assert "GIT_CONFIG_COUNT" not in git.git_environment(transport=True)
    assert "HTTPS_PROXY" not in git.git_environment()
    assert git.git_environment(transport=True)["HTTPS_PROXY"] == "http://proxy.invalid:8080"
    assert "protocol.allow=never" in git.git_args(None, ["ls-remote", git.URL])
    assert "protocol.https.allow=always" in git.git_args(None, ["ls-remote", git.URL])


def test_pause_between_ref_and_manifest_promotion_retains_previous(tmp_path, origin, monkeypatch):
    upstream, _, _, _ = origin
    cache = SyntheticCache(tmp_path / "cache", upstream)
    original = cache.refresh(lambda: True)
    new = append(origin)
    repo = cache.directory / original.repo
    cache._fetch(repo, new, Gate(lambda: True), since=original.published_at)
    incoming = git._snapshot(repo, new)
    active = True
    command = git.git_command

    def pause_after_ref(repo, args, **kwargs):
        nonlocal active
        result = command(repo, args, **kwargs)
        if args == ["update-ref", git.ACTIVE, new]:
            active = False
        return result

    monkeypatch.setattr(git, "git_command", pause_after_ref)
    with pytest.raises(ArchivePaused):
        cache._publish(incoming, Gate(lambda: active))
    with git.git_snapshot_reader(cache.directory) as actual:
        assert actual == (repo, original)
