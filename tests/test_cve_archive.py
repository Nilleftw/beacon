"""Public CVE cache integrity, bounded transport, pause, rollover and replay."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
from unittest.mock import Mock
from zipfile import ZIP_DEFLATED, ZipFile

import httpx
import pytest

from beacon.cve_archive import (
    API,
    RELEASE_ROOT,
    ArchivePaused,
    Cache,
    parse_release,
    snapshot_reader,
)
from tools.cvelist_lab import iter_records


def zipped(entries: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with ZipFile(stream, "w", compression=ZIP_DEFLATED) as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return stream.getvalue()


def baseline(value: bytes) -> bytes:
    return zipped({"cves.zip": zipped({"cves/2026/1xxx/CVE-2026-1000.json": value})})


def delta(value: bytes | None) -> bytes:
    return zipped({"deltaCves/CVE-2026-1000.json": value} if value is not None else {})


def release(day: str, hour: str, base: bytes, update: bytes) -> tuple[dict, dict[str, bytes]]:
    tag = f"cve_{day}_{hour}00Z"
    paths = {
        f"{RELEASE_ROOT}/{tag}/{day}_all_CVEs_at_midnight.zip.zip": base,
        f"{RELEASE_ROOT}/{tag}/{day}_delta_CVEs_at_{hour}00Z.zip": update,
    }
    return {
        "draft": False,
        "prerelease": False,
        "tag_name": tag,
        "published_at": f"{day}T{hour}:30:00Z",
        "assets": [
            {
                "name": path.rsplit("/", 1)[-1],
                "size": len(data),
                "state": "uploaded",
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "browser_download_url": path,
            }
            for path, data in paths.items()
        ],
    }, paths


class Upstream:
    def __init__(self, metadata, assets):
        self.metadata, self.assets = metadata, assets
        self.requests = []
        self.bad_asset = None
        self.redirect = None

    def send(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append(url)
        if url == API:
            return httpx.Response(200, json=self.metadata)
        if self.redirect:
            return httpx.Response(302, headers={"location": self.redirect})
        data = self.assets[url]
        if self.bad_asset == url:
            data = b"x" * len(data)
        return httpx.Response(200, headers={"content-length": str(len(data))}, stream=httpx.ByteStream(data))

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self.send), follow_redirects=False)


def test_same_baseline_reuses_download_and_only_updates_delta(tmp_path: Path):
    base = baseline(b"first")
    upstream = Upstream(*release("2026-12-28", "01", base, delta(b"second")))
    cache = Cache(tmp_path)
    with upstream.client() as client:
        first = cache.refresh(client, lambda: True)
        assert len(upstream.requests) == 3
        assert cache.refresh(client, lambda: True) == first
        assert len(upstream.requests) == 4  # only metadata
        # A restarted writer revalidates the stored bytes, but does not redownload.
        assert Cache(tmp_path).refresh(client, lambda: True) == first
        assert len(upstream.requests) == 5
        upstream.metadata, upstream.assets = release("2026-12-28", "02", base, delta(b"third"))
        second = cache.refresh(client, lambda: True)
        assert second.baseline_digest == first.baseline_digest
        assert second.delta_digest != first.delta_digest
        assert len(upstream.requests) == 7  # metadata + new cumulative delta
        assert upstream.requests[-1].endswith("_0200Z.zip")
        assert not (tmp_path / first.delta_name).exists()
        with snapshot_reader(tmp_path) as snapshot:
            assert snapshot == second
            assert list(iter_records(tmp_path / second.delta_name, expect_delta=True))[0][0] == b"third"
        assert not list(tmp_path.glob(".staging-*"))


def test_new_daily_baseline_and_empty_midnight_delta(tmp_path):
    upstream = Upstream(*release("2026-12-28", "23", baseline(b"old"), delta(b"old delta")))
    cache = Cache(tmp_path)
    with upstream.client() as client:
        old = cache.refresh(client, lambda: True)
        upstream.metadata, upstream.assets = release("2026-12-29", "00", baseline(b"new"), delta(None))
        new = cache.refresh(client, lambda: True)
        assert new.baseline_digest != old.baseline_digest
        assert not (tmp_path / old.baseline_name).exists()
        assert not (tmp_path / old.delta_name).exists()
        assert list(iter_records(tmp_path / new.delta_name, expect_delta=True)) == []
        assert len(list(tmp_path.glob("*.zip"))) == 2


def test_failed_hash_or_redirect_keeps_previous_snapshot(tmp_path):
    upstream = Upstream(*release("2026-12-28", "01", baseline(b"old"), delta(b"old")))
    cache = Cache(tmp_path)
    with upstream.client() as client:
        old = cache.refresh(client, lambda: True)
        old_manifest = (tmp_path / "manifest.json").read_bytes()
        upstream.metadata, upstream.assets = release("2026-12-29", "00", baseline(b"new"), delta(None))
        upstream.bad_asset = next(iter(upstream.assets))
        with pytest.raises(ValueError, match="SHA-256"):
            cache.refresh(client, lambda: True)
        assert (tmp_path / "manifest.json").read_bytes() == old_manifest
        assert (tmp_path / old.baseline_name).exists()
        upstream.bad_asset = None
        upstream.redirect = "https://example.invalid/attacker.zip"
        with pytest.raises(ValueError, match="redirect"):
            cache.refresh(client, lambda: True)
        assert "https://example.invalid/attacker.zip" not in upstream.requests
        assert (tmp_path / "manifest.json").read_bytes() == old_manifest
        assert not list(tmp_path.glob(".staging-*"))


def test_rollback_and_changed_same_release_rejected(tmp_path):
    upstream = Upstream(*release("2026-12-28", "02", baseline(b"current"), delta(b"current")))
    cache = Cache(tmp_path)
    with upstream.client() as client:
        cache.refresh(client, lambda: True)
        upstream.metadata, upstream.assets = release("2026-12-28", "01", baseline(b"old"), delta(b"old"))
        with pytest.raises(ValueError, match="rollback"):
            cache.refresh(client, lambda: True)
        upstream.metadata, upstream.assets = release(
            "2026-12-28", "02", baseline(b"changed"), delta(b"changed")
        )
        with pytest.raises(ValueError, match="same tag"):
            cache.refresh(client, lambda: True)
        assert len(upstream.requests) == 5


def test_corrupt_same_size_local_cache_is_repaired_on_restart(tmp_path):
    upstream = Upstream(*release("2026-12-28", "01", baseline(b"first"), delta(b"second")))
    with upstream.client() as client:
        snapshot = Cache(tmp_path).refresh(client, lambda: True)
        path = tmp_path / snapshot.delta_name
        path.write_bytes(b"x" * path.stat().st_size)
        assert Cache(tmp_path).refresh(client, lambda: True) == snapshot
        assert len(upstream.requests) == 5  # new metadata + repaired delta
        assert hashlib.sha256(path.read_bytes()).hexdigest() == snapshot.delta_digest


def test_pause_before_metadata_and_during_download_does_not_publish(tmp_path):
    upstream = Upstream(*release("2026-12-28", "01", baseline(b"first"), delta(b"second")))
    cache = Cache(tmp_path)
    with upstream.client() as client:
        with pytest.raises(ArchivePaused):
            cache.refresh(client, lambda: False)
        assert not upstream.requests
        enabled = Mock(side_effect=[True, True, False])
        with pytest.raises(ArchivePaused):
            cache.refresh(client, enabled)
        assert not (tmp_path / "manifest.json").exists()
        assert not list(tmp_path.glob(".staging-*"))


@pytest.mark.parametrize("change", ["wrong_url", "missing_digest", "wrong_delta", "prerelease", "asset_size"])
def test_metadata_requires_exact_verified_assets(change):
    data, _ = release("2026-12-28", "01", baseline(b"first"), delta(None))
    if change == "wrong_url":
        data["assets"][0]["browser_download_url"] = "https://example.invalid/file"
    elif change == "missing_digest":
        data["assets"][0]["digest"] = None
    elif change == "wrong_delta":
        data["assets"][1]["name"] = "2026-12-28_delta_CVEs_at_0200Z.zip"
    elif change == "prerelease":
        data["prerelease"] = True
    else:
        data["assets"][0]["size"] = 2**40
    with pytest.raises(ValueError):
        parse_release(data)


def test_worker_off_makes_no_http_requests(monkeypatch, tmp_path):
    from tools import cve_archive_worker as worker

    monkeypatch.setattr(worker, "enabled", lambda _engine: False)
    update = Mock()
    monkeypatch.setattr(worker, "state", update)
    client = Mock()
    cache = Mock()
    assert worker.refresh_once(None, cache, client) is None
    update.assert_called_once_with(None, "paused")
    cache.refresh.assert_not_called()
    client.stream.assert_not_called()
