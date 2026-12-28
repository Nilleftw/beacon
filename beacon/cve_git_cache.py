"""Bounded official CVE List Git transport and atomic, read-only snapshot handoff.

Only the public-feed worker writes the bare repository. No checkout, remote
configuration, credentials, extension protocols or executable Git content are
needed. The importer sees only a locally verified commit/tree under a lock.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from beacon.cve_archive import Gate, load_manifest

URL = "https://github.com/CVEProject/cvelistV5.git"
HEAD = "refs/heads/main"
ACTIVE = "refs/beacon/active"
STAGED = "refs/beacon/staged"
OID = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"git-cache-[0-9a-f]{32}")
DAY = 86400
MAX_CONTINUITY = 7 * DAY
SOFT_LIMIT = 1024**3
PACK_LIMIT = 256
HARD_LIMIT = 2 * 1024**3
DISK_RESERVE = 128 * 1024**2
GIT_TIMEOUT = 600
# The public upstream uses SHA-1 object identifiers. The importer additionally
# verifies each blob's SHA-1 and records its SHA-256 evidence digest.
CONFIG = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"


class GitFailure(ValueError):
    def __init__(self, reason: str):
        super().__init__(f"CVE Git cache {reason}")
        self.reason = reason


@dataclass(frozen=True)
class GitSnapshot:
    commit: str
    tree: str
    published_at: str
    repo: str


def git_environment(*, transport: bool = False) -> dict[str, str]:
    # No inherited Git config, URL rewriting, origin credentials, askpass,
    # arbitrary executable path, HTTP headers, SSH, or replacement objects.
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PROTOCOL_FROM_USER": "0",
        "GIT_NO_LAZY_FETCH": "1",
    }
    # Standard deployment HTTPS proxies are infrastructure, not an operator
    # supplied source URL. The fixed TLS origin and certificate checks remain
    # enforced. The offline importer inherits none of these variables.
    if transport:
        for key in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def git_args(repo: Path | None, args: Sequence[str]) -> list[str]:
    result = [
        "git",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "http.sslVerify=true",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.lowSpeedLimit=128",
        "-c",
        "http.lowSpeedTime=180",
        "-c",
        "credential.helper=",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "gc.auto=0",
        "-c",
        "maintenance.auto=false",
        "-c",
        "fetch.unpackLimit=1",
        "-c",
        "fetch.writeCommitGraph=false",
        "-c",
        "fetch.fsckObjects=true",
        "-c",
        "transfer.fsckObjects=true",
        "-c",
        "submodule.recurse=false",
        "-c",
        "pack.threads=1",
        "-c",
        "core.multiPackIndex=false",
    ]
    if repo is not None:
        result += ["--git-dir", str(repo)]
    return [*result, *args]


def _repo_size(repo: Path) -> int:
    total = 0
    for folder, dirs, names in os.walk(repo, followlinks=False):
        for name in dirs + names:
            path = Path(folder) / name
            if path.is_symlink():
                raise GitFailure("integrity")
        for name in names:
            try:
                total += (Path(folder) / name).stat().st_size
            except FileNotFoundError:
                # Git's temporary pack files can disappear while a fetch runs.
                continue
    return total


def _validate_repo(repo: Path) -> None:
    if (
        repo.is_symlink()
        or not repo.is_dir()
        or (repo / "config").is_symlink()
        or (repo / "config").stat().st_size != len(CONFIG)
        or (repo / "config").read_text() != CONFIG
    ):
        raise GitFailure("integrity")
    # In particular don't allow an installed local config/alternates to read
    # other repositories or trigger arbitrary processes or lazy network I/O.
    for name in ("objects", "refs", "objects/info", "objects/pack", "shallow", "HEAD", "packed-refs"):
        if (repo / name).is_symlink():
            raise GitFailure("integrity")
    for name in ("objects/info/alternates", "objects/info/http-alternates", "commondir", "config.worktree"):
        if (repo / name).exists() or (repo / name).is_symlink():
            raise GitFailure("integrity")


def git_command(
    repo: Path | None,
    args: list[str],
    *,
    timeout: float = 120,
    gate: Gate | None = None,
    output_limit: int = 128 * 1024**2,
    monitor: bool = False,
) -> bytes:
    if gate:
        gate.check(force=True)
    if repo is not None:
        _validate_repo(repo)
    # Temporary output streams avoid unbounded stdout/stderr pipes. Importer
    # and writer use a read-only container root plus bounded temporary files.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(
            git_args(repo, args),
            env=git_environment(transport=monitor),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=errors,
            cwd="/",
            start_new_session=True,
        )
        deadline, next_measure = time.monotonic() + timeout, 0.0
        try:
            while process.poll() is None:
                now = time.monotonic()
                if gate:
                    gate.check()
                if now >= deadline:
                    raise GitFailure("transport" if monitor else "integrity")
                if (
                    os.fstat(output.fileno()).st_size > output_limit
                    or os.fstat(errors.fileno()).st_size > 4 * 1024**2
                ):
                    raise GitFailure("capacity")
                if monitor and repo is not None and now >= next_measure:
                    if _repo_size(repo) > HARD_LIMIT or shutil.disk_usage(repo).free < DISK_RESERVE:
                        raise GitFailure("capacity")
                    next_measure = now + 2
                time.sleep(0.1)
            if (
                monitor
                and repo is not None
                and (_repo_size(repo) > HARD_LIMIT or shutil.disk_usage(repo).free < DISK_RESERVE)
            ):
                raise GitFailure("capacity")
            if process.returncode:
                errors.seek(0)
                diagnostic = errors.read(4096).lower()
                corrupt = any(
                    marker in diagnostic
                    for marker in (
                        b"fsck",
                        b"corrupt",
                        b"bad object",
                        b"missing blob",
                        b"invalid object",
                        b"checksum",
                        b"not a git repository",
                    )
                )
                shallow_error = any(
                    marker in diagnostic
                    for marker in (
                        b"no commits selected",
                        b"shallow update not allowed",
                        b"not our ref",
                    )
                )
                raise GitFailure(
                    "continuity" if shallow_error else "integrity" if corrupt or not monitor else "transport"
                )
            if os.fstat(output.fileno()).st_size > output_limit:
                raise GitFailure("capacity")
            output.seek(0)
            return output.read(output_limit + 1)
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait()


def _oid(raw: bytes) -> str:
    value = raw.decode("ascii").strip()
    if not OID.fullmatch(value):
        raise GitFailure("integrity")
    return value


def _snapshot(repo: Path, commit: str, gate: Gate | None = None) -> GitSnapshot:
    if not OID.fullmatch(commit):
        raise GitFailure("integrity")
    resolved = _oid(
        git_command(repo, ["rev-parse", "--verify", commit + "^{commit}"], gate=gate, output_limit=1024)
    )
    if resolved != commit:
        raise GitFailure("integrity")
    tree = _oid(
        git_command(repo, ["rev-parse", "--verify", commit + "^{tree}"], gate=gate, output_limit=1024)
    )
    timestamp = int(
        git_command(repo, ["show", "-s", "--format=%ct", commit], gate=gate, output_limit=1024).strip()
    )
    published = datetime.fromtimestamp(timestamp, UTC)
    if published > datetime.now(UTC) + timedelta(minutes=10):
        raise GitFailure("continuity")
    return GitSnapshot(commit, tree, published.isoformat(), repo.name)


def load_git_manifest(directory: Path) -> GitSnapshot | None:
    try:
        with (directory / "git-manifest.json").open("rb") as stream:
            raw = stream.read(4097)
    except FileNotFoundError:
        return None
    if len(raw) > 4096:
        raise GitFailure("integrity")
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or set(data) != {"commit", "tree", "published_at", "repo"}:
            raise ValueError
        if not all(isinstance(value, str) for value in data.values()):
            raise ValueError
        if (
            not OID.fullmatch(data["commit"])
            or not OID.fullmatch(data["tree"])
            or not REPOSITORY.fullmatch(data["repo"])
        ):
            raise ValueError
        if datetime.fromisoformat(data["published_at"]).tzinfo is None:
            raise ValueError
        return GitSnapshot(**data)
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise GitFailure("integrity") from exc


@contextmanager
def git_snapshot_reader(directory: Path) -> Iterator[tuple[Path, GitSnapshot] | None]:
    try:
        stream = (directory / "cache.lock").open("rb")
    except FileNotFoundError:
        yield None
        return
    with stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        snapshot = load_git_manifest(directory)
        if snapshot is None:
            yield None
            return
        repo = directory / snapshot.repo
        # No writes (including Git optional locks) in the DB-only importer.
        if (
            _snapshot(repo, snapshot.commit) != snapshot
            or _oid(git_command(repo, ["rev-parse", "--verify", ACTIVE], output_limit=1024))
            != snapshot.commit
        ):
            raise GitFailure("integrity")
        yield repo, snapshot


class GitCache:
    def __init__(self, directory: Path):
        self.directory = directory
        self.checked: GitSnapshot | None = None

    def _advertised(self, gate: Gate) -> str:
        raw = git_command(
            None,
            ["ls-remote", "--exit-code", "--refs", URL, HEAD],
            gate=gate,
            timeout=GIT_TIMEOUT,
            output_limit=1024,
            monitor=True,
        )
        parts = raw.decode("ascii").strip().split("\t")
        if len(parts) != 2 or parts[1] != HEAD or not OID.fullmatch(parts[0]):
            raise GitFailure("integrity")
        return parts[0]

    def _init(self, repo: Path) -> None:
        git_command(
            None, ["init", "--bare", "--object-format=sha1", "--template=", str(repo)], output_limit=4096
        )
        (repo / "config").write_text(CONFIG)

    def _fetch(self, repo: Path, revision: str, gate: Gate, *, since: str | None = None) -> None:
        if not OID.fullmatch(revision):
            raise GitFailure("integrity")
        depth = ["--depth=1"] if since is None else ["--shallow-since=" + since]
        git_command(
            repo,
            [
                "fetch",
                "--keep",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                *depth,
                URL,
                "+" + revision + ":" + STAGED,
            ],
            gate=gate,
            timeout=GIT_TIMEOUT,
            output_limit=4096,
            monitor=True,
        )
        if (
            _oid(git_command(repo, ["rev-parse", "--verify", STAGED], gate=gate, output_limit=1024))
            != revision
        ):
            raise GitFailure("integrity")

    def _fsck(self, repo: Path, gate: Gate) -> None:
        # Once per cold cache/recovery, not on every incremental refresh. Fetch
        # itself verifies new object integrity and connectivity. Imports verify
        # individual blob hashes even when no new fetch is needed.
        git_command(
            repo,
            ["fsck", "--full", "--no-reflogs", "--no-dangling", "--no-progress"],
            gate=gate,
            timeout=GIT_TIMEOUT,
            output_limit=4 * 1024**2,
        )

    def _publish(self, snapshot: GitSnapshot, gate: Gate) -> None:
        gate.check(force=True)
        repo = self.directory / snapshot.repo
        try:
            previous = load_git_manifest(self.directory)
        except (GitFailure, OSError):
            previous = None
        try:
            git_command(repo, ["update-ref", ACTIVE, snapshot.commit], gate=gate, output_limit=1024)
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.directory, prefix=".git-manifest-", delete=False
            ) as file:
                try:
                    json.dump(asdict(snapshot), file)
                    file.flush()
                    os.fsync(file.fileno())
                    gate.check(force=True)
                    os.replace(file.name, self.directory / "git-manifest.json")
                    fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                finally:
                    Path(file.name).unlink(missing_ok=True)
        except BaseException:
            # A pause or interruption between ref update and manifest promotion
            # must leave the previous verified snapshot readable. This is a
            # local rollback only; no external I/O or newly selected evidence.
            if previous and previous.repo == snapshot.repo:
                try:
                    if load_git_manifest(self.directory) == previous:
                        git_command(repo, ["update-ref", ACTIVE, previous.commit], output_limit=1024)
                except (GitFailure, OSError):
                    pass  # Reader fails closed; next writer check repairs the ref.
            raise
        self.checked = snapshot

    def _cleanup_replaced(self, snapshot: GitSnapshot) -> None:
        for path in self.directory.iterdir():
            if (
                REPOSITORY.fullmatch(path.name)
                and path.name != snapshot.repo
                and path.is_dir()
                and not path.is_symlink()
            ):
                shutil.rmtree(path)
        # Only delete the two known, owned legacy ZIP objects after the Git
        # snapshot is durable. Manual/pinned modes never enter this code.
        try:
            legacy = load_manifest(self.directory)
            if legacy:
                (self.directory / legacy.baseline_name).unlink(missing_ok=True)
                (self.directory / legacy.delta_name).unlink(missing_ok=True)
                (self.directory / "manifest.json").unlink(missing_ok=True)
        except (ValueError, OSError):
            pass  # An unrecognized file is never deleted automatically.

    def _replacement(self, revision: str, previous: GitSnapshot | None, gate: Gate) -> GitSnapshot:
        if shutil.disk_usage(self.directory).free < DISK_RESERVE + 512 * 1024**2:
            raise GitFailure("capacity")
        repo = self.directory / ("git-cache-" + uuid4().hex)
        try:
            self._init(repo)
            self._fetch(repo, revision, gate)
            snapshot = _snapshot(repo, revision, gate)
            if previous and datetime.fromisoformat(snapshot.published_at) < datetime.fromisoformat(
                previous.published_at
            ):
                raise GitFailure("continuity")
            self._fsck(repo, gate)
            self._publish(snapshot, gate)
        except BaseException:
            # Never discard the newly active repo following an interruption
            # immediately after atomic publish.
            if self.checked is None or self.checked.repo != repo.name:
                try:
                    current = load_git_manifest(self.directory)
                except GitFailure:
                    current = None
                if current is None or current.repo != repo.name:
                    shutil.rmtree(repo, ignore_errors=True)
            raise
        self._cleanup_replaced(snapshot)
        return snapshot

    def _maintenance(self, repo: Path, snapshot: GitSnapshot, gate: Gate, cursors: Sequence[str]) -> None:
        # Keep at most the three currently enabled vendor cursors as extra
        # roots. Disabled/stale cursors may instead reindex the local snapshot.
        packs = sum(1 for _ in (repo / "objects/pack").glob("*.pack"))
        if _repo_size(repo) < SOFT_LIMIT and packs < PACK_LIMIT:
            return
        marker = repo / "beacon-maintained"
        if marker.is_file() and time.time() - marker.stat().st_mtime < DAY:
            return
        refs = git_command(
            repo, ["for-each-ref", "--format=%(refname)", "refs/beacon/cursors"], gate=gate, output_limit=4096
        )
        for ref in refs.decode("ascii").splitlines():
            git_command(repo, ["update-ref", "-d", ref], gate=gate, output_limit=1024)
        for i, cursor in enumerate(dict.fromkeys(cursors)):
            if not OID.fullmatch(cursor) or cursor == snapshot.commit:
                continue
            try:
                _snapshot(repo, cursor, gate)
            except GitFailure:
                continue
            git_command(
                repo, ["update-ref", "refs/beacon/cursors/" + str(i), cursor], gate=gate, output_limit=1024
            )
        # The exact pinned commit is already present, so this is not a new
        # initial download. Shallow the tip, expire reflogs and repack under
        # the same exclusive lock. If too little disk is available fail closed.
        self._fetch(repo, snapshot.commit, gate)
        git_command(repo, ["update-ref", "-d", STAGED], gate=gate, output_limit=1024)
        git_command(repo, ["reflog", "expire", "--expire=now", "--all"], gate=gate, output_limit=4096)
        for path in (repo / "objects/pack").glob("*.keep"):
            path.unlink()
        git_command(
            repo, ["gc", "--prune=now"], gate=gate, timeout=GIT_TIMEOUT, monitor=True, output_limit=4096
        )
        self._fsck(repo, gate)
        if _snapshot(repo, snapshot.commit, gate) != snapshot:
            raise GitFailure("integrity")
        marker.touch()

    def refresh(
        self,
        enabled: Callable[[], bool],
        *,
        force: bool = False,
        cursors: Sequence[str] = (),
        prior: GitSnapshot | None = None,
    ) -> GitSnapshot:
        gate = Gate(enabled)
        gate.check(force=True)
        self.directory.mkdir(parents=True, exist_ok=True)
        with (self.directory / "cache.lock").open("a") as lock:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    gate.check()
                    time.sleep(0.2)
            gate.check(force=True)
            try:
                previous = load_git_manifest(self.directory)
            except (GitFailure, OSError):
                previous = None
                force = True
            # If local cache is lost, the DB's last verified commit timestamp
            # remains a lower bound against rollback.
            if prior and (
                previous is None
                or datetime.fromisoformat(prior.published_at) > datetime.fromisoformat(previous.published_at)
            ):
                previous, force = prior, True
            revision = self._advertised(gate)
            if previous is None or force:
                return self._replacement(revision, previous, gate)
            repo = self.directory / previous.repo
            try:
                if _snapshot(repo, previous.commit, gate) != previous:
                    raise GitFailure("integrity")
                if self.checked != previous:
                    self._fsck(repo, gate)
                # Crash recovery: the durable manifest determines the active
                # verified state even if the ref had just been advanced.
                git_command(repo, ["update-ref", ACTIVE, previous.commit], gate=gate, output_limit=1024)
            except (GitFailure, OSError):
                return self._replacement(revision, previous, gate)
            self.checked = previous
            try:
                self._maintenance(repo, previous, gate, cursors)
            except GitFailure as exc:
                if exc.reason in {"integrity", "capacity"}:
                    return self._replacement(revision, previous, gate)
                raise
            if revision == previous.commit:
                self._cleanup_replaced(previous)
                return previous
            # Bounded ancestry fetch, including yesterday's exact shallow tip.
            # A long outage triggers a verified replacement, not a daily clone.
            old = datetime.fromisoformat(previous.published_at)
            # A known older advertised revision is a rollback, not a network
            # error or a reason to redownload a large baseline.
            try:
                known = _snapshot(repo, revision, gate)
            except GitFailure:
                known = None
            if known and datetime.fromisoformat(known.published_at) < old:
                raise GitFailure("continuity")
            if time.time() - old.timestamp() > MAX_CONTINUITY:
                return self._replacement(revision, previous, gate)
            since = (old - timedelta(seconds=1)).isoformat()
            try:
                self._fetch(repo, revision, gate, since=since)
                snapshot = _snapshot(repo, revision, gate)
                if datetime.fromisoformat(snapshot.published_at) < old:
                    raise GitFailure("continuity")
                # The advertised branch must be a descendant; do not silently
                # treat a force-push or missing continuity as incremental.
                try:
                    git_command(
                        repo,
                        ["merge-base", "--is-ancestor", previous.commit, revision],
                        gate=gate,
                        output_limit=1024,
                    )
                except GitFailure as exc:
                    raise GitFailure("continuity") from exc
            except GitFailure as exc:
                if exc.reason in {"integrity", "continuity", "capacity"}:
                    return self._replacement(revision, previous, gate)
                raise
            self._publish(snapshot, gate)
            self._cleanup_replaced(snapshot)
            return snapshot
