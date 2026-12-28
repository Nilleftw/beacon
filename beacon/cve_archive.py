"""Bounded, content-verified public CVE List cache with atomic snapshot handoff.

Only the catalog worker writes this directory; the database-only importer mounts
it read-only. Digests come from the official GitHub release API.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

API = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
RELEASE_ROOT = "https://github.com/CVEProject/cvelistV5/releases/download"
TAG = re.compile(r"cve_(\d{4}-\d{2}-\d{2})_([0-2]\d)00Z")
SHA256 = re.compile(r"[0-9a-f]{64}")
REDIRECT_HOSTS = frozenset({"release-assets.githubusercontent.com", "objects.githubusercontent.com"})
METADATA_LIMIT = 2 * 1024 * 1024
BASELINE_LIMIT = 2 * 1024**3
DELTA_LIMIT = 128 * 1024**2
CHUNK = 1024 * 1024
DISK_RESERVE = 64 * 1024**2
DOWNLOAD_TIMEOUT = 30 * 60


class ArchivePaused(Exception):
    """The last selected archive module was paused."""


@dataclass(frozen=True)
class Asset:
    name: str
    url: str
    digest: str
    size: int


@dataclass(frozen=True)
class Release:
    tag: str
    published_at: str
    baseline: Asset
    delta: Asset


@dataclass(frozen=True)
class Snapshot:
    tag: str
    published_at: str
    baseline_digest: str
    baseline_inner_digest: str
    baseline_size: int
    delta_digest: str
    delta_size: int

    @property
    def baseline_name(self) -> str:
        return f"baseline-{self.baseline_digest}.zip"

    @property
    def delta_name(self) -> str:
        return f"delta-{self.delta_digest}.zip"


def tag_time(tag: str) -> datetime:
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("Invalid CVE release tag")
    return datetime.fromisoformat(f"{match[1]}T{match[2]}:00:00+00:00")


def publication_time(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        raise ValueError("Invalid CVE release publication time")
    return timestamp.astimezone(UTC)


def check_asset(data: dict[str, object], tag: str, limit: int) -> Asset:
    name, digest, size = data.get("name"), data.get("digest"), data.get("size")
    if (
        not isinstance(name, str)
        or not isinstance(digest, str)
        or not digest.startswith("sha256:")
        or not SHA256.fullmatch(digest[7:])
        or type(size) is not int
        or not 0 < size <= limit
        or data.get("state") != "uploaded"
    ):
        raise ValueError("Invalid CVE release asset")
    url = f"{RELEASE_ROOT}/{tag}/{name}"
    if data.get("browser_download_url") != url:
        raise ValueError("Unexpected CVE release asset URL")
    return Asset(name, url, digest[7:], size)


def parse_release(data: object) -> Release:
    if not isinstance(data, dict) or data.get("draft") is not False or data.get("prerelease") is not False:
        raise ValueError("Invalid CVE release metadata")
    tag, published_at = data.get("tag_name"), data.get("published_at")
    if not isinstance(tag, str) or not isinstance(published_at, str):
        raise ValueError("Missing CVE release metadata")
    released = tag_time(tag)
    if publication_time(published_at) < released:
        raise ValueError("CVE release precedes its tag")
    day, hour = released.strftime("%Y-%m-%d"), released.strftime("%H")
    baseline_names = {f"{day}_all_CVEs_at_midnight.zip", f"{day}_all_CVEs_at_midnight.zip.zip"}
    delta_name = f"{day}_delta_CVEs_at_{hour}00Z.zip"
    assets = data.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Missing CVE release assets")
    base = [a for a in assets if isinstance(a, dict) and a.get("name") in baseline_names]
    delta = [a for a in assets if isinstance(a, dict) and a.get("name") == delta_name]
    if len(base) != 1 or len(delta) != 1:
        raise ValueError("CVE release lacks a uniquely identified baseline and cumulative delta")
    return Release(
        tag, published_at, check_asset(base[0], tag, BASELINE_LIMIT), check_asset(delta[0], tag, DELTA_LIMIT)
    )


def check_snapshot(data: object) -> Snapshot:
    if not isinstance(data, dict) or set(data) != {
        "tag",
        "published_at",
        "baseline_digest",
        "baseline_inner_digest",
        "baseline_size",
        "delta_digest",
        "delta_size",
    }:
        raise ValueError("Invalid archive snapshot manifest")
    for key in ("tag", "published_at", "baseline_digest", "baseline_inner_digest", "delta_digest"):
        if not isinstance(data[key], str):
            raise ValueError("Invalid archive snapshot value")
    tag_time(data["tag"])
    if publication_time(data["published_at"]) < tag_time(data["tag"]):
        raise ValueError("Invalid archive snapshot publication time")
    for key in ("baseline_digest", "baseline_inner_digest", "delta_digest"):
        if not SHA256.fullmatch(data[key]):
            raise ValueError("Invalid archive snapshot digest")
    for key, limit in (("baseline_size", BASELINE_LIMIT), ("delta_size", DELTA_LIMIT)):
        if type(data[key]) is not int or not 0 < data[key] <= limit:
            raise ValueError("Invalid archive snapshot size")
    return Snapshot(**data)


def load_manifest(directory: Path) -> Snapshot | None:
    try:
        with (directory / "manifest.json").open("rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise ValueError("Archive snapshot manifest too large")
        return check_snapshot(json.loads(raw))
    except FileNotFoundError:
        return None


@contextmanager
def snapshot_reader(directory: Path) -> Iterator[Snapshot | None]:
    """The writer cannot remove any files in use by this read-only importer."""
    try:
        stream = (directory / "cache.lock").open("rb")
    except FileNotFoundError:
        yield None
        return
    with stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        snapshot = load_manifest(directory)
        if snapshot is not None:
            for name, size in (
                (snapshot.baseline_name, snapshot.baseline_size),
                (snapshot.delta_name, snapshot.delta_size),
            ):
                if (directory / name).stat().st_size != size:
                    raise ValueError("Archive cache asset size mismatch")
        yield snapshot


class Gate:
    def __init__(self, enabled: Callable[[], bool]):
        self.enabled = enabled
        self.last = float("-inf")

    def check(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if force or now - self.last >= 5:
            if not self.enabled():
                raise ArchivePaused
            self.last = now


def read_release(client: httpx.Client, gate: Gate) -> Release:
    gate.check(force=True)
    with client.stream(
        "GET", API, headers={"Accept": "application/vnd.github+json", "Accept-Encoding": "identity"}
    ) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_bytes():
            gate.check()
            data.extend(chunk)
            if len(data) > METADATA_LIMIT:
                raise ValueError("CVE release metadata too large")
    return parse_release(json.loads(data))


def validate_redirect(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in REDIRECT_HOSTS
        or not parsed.path.startswith("/")
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ValueError("Unapproved CVE asset redirect")


def download(client: httpx.Client, asset: Asset, path: Path, gate: Gate) -> None:
    gate.check(force=True)
    digest, total = hashlib.sha256(), 0
    if shutil.disk_usage(path.parent).free < asset.size + DISK_RESERVE:
        raise OSError("Insufficient disk space for CVE archive download")
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT
    current = asset.url
    for _ in range(4):
        with client.stream("GET", current, headers={"Accept-Encoding": "identity"}) as response:
            if response.is_redirect:
                current = urljoin(current, response.headers.get("location", ""))
                validate_redirect(current)
                continue
            response.raise_for_status()
            if (
                response.status_code != 200
                or response.headers.get("content-encoding", "identity") != "identity"
            ):
                raise ValueError("Invalid CVE asset response")
            size = response.headers.get("content-length")
            if size is not None and size != str(asset.size):
                raise ValueError("Unexpected CVE asset response size")
            with path.open("wb") as stream:
                for chunk in response.iter_raw(chunk_size=CHUNK):
                    gate.check()
                    if time.monotonic() >= deadline:
                        raise TimeoutError("CVE archive download exceeded time limit")
                    total += len(chunk)
                    if total > asset.size:
                        raise ValueError("CVE asset exceeds published size")
                    digest.update(chunk)
                    stream.write(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            if total != asset.size or digest.hexdigest() != asset.digest:
                raise ValueError("CVE asset failed SHA-256 or size verification")
            return
    raise ValueError("CVE asset redirect limit exceeded")


def inner_baseline(outer: Path, inner: Path, asset: Asset, gate: Gate) -> tuple[str, int]:
    if not asset.name.endswith(".zip.zip"):
        if not zipfile.is_zipfile(outer):
            raise ValueError("Invalid CVE baseline ZIP")
        os.replace(outer, inner)
        return asset.digest, asset.size
    digest, total = hashlib.sha256(), 0
    with zipfile.ZipFile(outer) as archive:
        members = archive.infolist()
        if len(members) != 1 or members[0].filename != "cves.zip":
            raise ValueError("Unexpected nested CVE baseline ZIP")
        member = members[0]
        if not 0 < member.file_size <= BASELINE_LIMIT:
            raise ValueError("Nested CVE baseline exceeds size limit")
        if shutil.disk_usage(inner.parent).free < member.file_size + DISK_RESERVE:
            raise OSError("Insufficient disk space for CVE baseline extraction")
        with archive.open(member) as source, inner.open("wb") as target:
            for chunk in iter(lambda: source.read(CHUNK), b""):
                gate.check()
                total += len(chunk)
                if total > member.file_size:
                    raise ValueError("Nested CVE baseline exceeds published size")
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if total != member.file_size or not zipfile.is_zipfile(inner):
            raise ValueError("Invalid nested CVE baseline ZIP")
    return digest.hexdigest(), total


class Cache:
    def __init__(self, directory: Path):
        self.directory = directory
        self.verified: dict[Path, tuple[int, int, str]] = {}

    def valid(self, path: Path, size: int, digest: str, gate: Gate) -> bool:
        try:
            stat = path.stat()
        except FileNotFoundError:
            return False
        if stat.st_size != size or path.is_symlink() or not path.is_file():
            return False
        key = (stat.st_size, stat.st_mtime_ns, digest)
        if self.verified.get(path) == key:
            return True
        actual = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(CHUNK), b""):
                gate.check()
                actual.update(chunk)
        if actual.hexdigest() != digest:
            return False
        self.verified[path] = key
        return True

    def refresh(self, client: httpx.Client, enabled: Callable[[], bool]) -> Snapshot:
        # The independent writer lock also handles a catalog process restart or
        # lost database leadership without concurrent staging directories.
        with (self.directory / "writer.lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for path in self.directory.glob(".staging-*"):
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
            return self._refresh(client, enabled)

    def _refresh(self, client: httpx.Client, enabled: Callable[[], bool]) -> Snapshot:
        gate = Gate(enabled)
        release = read_release(client, gate)
        root = self.directory
        try:
            previous = load_manifest(root)
        except (ValueError, RecursionError):
            # A corrupted local manifest is not evidence; obtain a new verified snapshot.
            previous = None
        if previous is not None and tag_time(release.tag) < tag_time(previous.tag):
            raise ValueError("CVE release rollback rejected")
        if (
            previous is not None
            and release.tag == previous.tag
            and (
                release.baseline.digest != previous.baseline_digest
                or release.delta.digest != previous.delta_digest
            )
        ):
            raise ValueError("CVE release assets changed under the same tag")
        with tempfile.TemporaryDirectory(prefix=".staging-", dir=root) as staging:
            stage = Path(staging)
            baseline = stage / "baseline.zip"
            delta = stage / "delta.zip"
            current_baseline = root / f"baseline-{release.baseline.digest}.zip"
            current_delta = root / f"delta-{release.delta.digest}.zip"
            reuse_baseline = (
                previous is not None
                and previous.baseline_digest == release.baseline.digest
                and self.valid(current_baseline, previous.baseline_size, previous.baseline_inner_digest, gate)
            )
            if reuse_baseline and previous is not None:
                inner_digest, inner_size = previous.baseline_inner_digest, previous.baseline_size
            else:
                outer = stage / "outer.zip"
                download(client, release.baseline, outer, gate)
                inner_digest, inner_size = inner_baseline(outer, baseline, release.baseline, gate)
                outer.unlink(missing_ok=True)
            reuse_delta = self.valid(current_delta, release.delta.size, release.delta.digest, gate)
            if not reuse_delta:
                download(client, release.delta, delta, gate)
                if not zipfile.is_zipfile(delta):
                    raise ValueError("Invalid CVE cumulative delta ZIP")
            snapshot = Snapshot(
                release.tag,
                release.published_at,
                release.baseline.digest,
                inner_digest,
                inner_size,
                release.delta.digest,
                release.delta.size,
            )
            gate.check(force=True)
            with (root / "cache.lock").open("a+b") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                gate.check(force=True)
                if not reuse_baseline:
                    os.replace(baseline, current_baseline)
                if not reuse_delta:
                    os.replace(delta, current_delta)
                if snapshot != previous or not reuse_baseline or not reuse_delta:
                    manifest = stage / "manifest.json"
                    with manifest.open("w") as stream:
                        json.dump(asdict(snapshot), stream)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(manifest, root / "manifest.json")
                    directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                # Only prune our own immutable assets once the manifest is durable
                # and no importer can still be reading the old generation.
                for path in root.glob("*.zip"):
                    if re.fullmatch(r"(?:baseline|delta)-[0-9a-f]{64}\.zip", path.name) and path not in {
                        current_baseline,
                        current_delta,
                    }:
                        path.unlink()
                for path, digest in ((current_baseline, inner_digest), (current_delta, release.delta.digest)):
                    stat = path.stat()
                    self.verified[path] = (stat.st_size, stat.st_mtime_ns, digest)
            self.verified = {path: self.verified[path] for path in (current_baseline, current_delta)}
        return snapshot
