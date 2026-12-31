"""Read immutable CVE List objects from an already verified local bare Git cache.

No network, checkout, external diff, submodule or repository-provided code is used.
The caller holds the cache's shared lock for the complete replay.
"""

from __future__ import annotations

import hashlib
import os
import re
import select
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

from beacon.cve_git_cache import git_args, git_command, git_environment
from beacon.cvelist import MAX_RECORD

OID = re.compile(rb"[0-9a-f]{40}")
PATH = re.compile(rb"cves/([0-9]{4})/([0-9]+)xxx/(CVE-([0-9]{4})-([0-9]{4,19}))\.json")
METADATA_PATHS = (b"cves/delta.json", b"cves/deltaLog.json")
MAX_MEMBERS = 600_000
MAX_UNCOMPRESSED_RECORDS = 12 * 1024**3
LIST_OUTPUT_LIMIT = 128 * 1024**2
REPLAY_TIMEOUT = 30 * 60
OBJECT_TIMEOUT = 60


def _revision(value: str) -> None:
    if not OID.fullmatch(value.encode("ascii")):
        raise ValueError("Invalid CVE Git object identity")


def commit_available(repo: Path, commit: str) -> bool:
    """A previously verified endpoint need not remain after bounded cache pruning."""
    _revision(commit)
    # --batch-check reports missing objects without conflating corruption or a
    # subprocess failure with an ordinary pruned commit. All arguments are fixed
    # except the already validated 40-character object identifier.
    result = subprocess.run(git_args(repo, ["cat-file", "--batch-check=%(objectname) %(objecttype)"]),
                            input=commit.encode("ascii") + b"\n", timeout=30, check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=git_environment())
    if result.returncode or len(result.stdout) > 256:
        raise ValueError("CVE Git cursor lookup failed")
    if result.stdout.strip() == commit.encode("ascii") + b" missing":
        return False
    if result.stdout.strip() != commit.encode("ascii") + b" commit":
        raise ValueError("CVE Git cursor is not a commit")
    return True


def can_replay_delta(repo: Path, prior: str, commit: str) -> bool:
    """Only compare known ancestor endpoints; shallow/pruned history reindexes locally."""
    _revision(commit)
    if prior == commit:
        return True
    if not commit_available(repo, prior):
        return False
    result = subprocess.run(git_args(repo, ["merge-base", "--is-ancestor", prior, commit]),
                            timeout=30, check=False, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=git_environment())
    if result.returncode not in (0, 1):
        raise ValueError("CVE Git cursor ancestry lookup failed")
    return result.returncode == 0


def _id(path: bytes) -> str | None:
    if path in METADATA_PATHS:
        return None
    match = PATH.fullmatch(path)
    if (
        match is None or match[1] != match[4]
        or match[2] != str(int(match[5]) // 1000).encode("ascii")
    ):
        raise ValueError("Unexpected CVE Git tree path")
    return match[3].decode("ascii")


def _object(mode: bytes, oid: bytes) -> str:
    if mode != b"100644" or not OID.fullmatch(oid) or oid == b"0" * 40:
        raise ValueError("Invalid CVE Git regular blob")
    return oid.decode("ascii")


def _fields(data: bytes) -> list[bytes]:
    if not data:
        return []
    if not data.endswith(b"\0"):
        raise ValueError("Truncated CVE Git path output")
    return data[:-1].split(b"\0")


def _entries(
    repo: Path, commit: str, prior: str | None, additions: set[str] | None = None,
) -> Iterator[tuple[str, str | None]]:
    _revision(commit)
    seen: set[str] = set()
    if prior is None:
        data = git_command(repo, ["ls-tree", "-r", "-z", "--full-tree", commit, "--", "cves"],
                           output_limit=LIST_OUTPUT_LIMIT)
        for entry in _fields(data):
            header, path = entry.split(b"\t", 1)
            mode, kind, oid = header.split(b" ")
            cve = _id(path)
            blob = _object(mode, oid)
            if kind != b"blob":
                raise ValueError("Unexpected CVE Git object type")
            if cve is None:
                continue
            if cve in seen or len(seen) >= MAX_MEMBERS:
                raise ValueError("Duplicate CVE or Git record limit exceeded")
            seen.add(cve)
            yield cve, blob
    else:
        _revision(prior)
        data = git_command(repo, ["diff", "--raw", "-z", "--no-abbrev", "--no-renames",
                                  "--no-ext-diff", "--no-textconv", prior, commit, "--", "cves"],
                           output_limit=LIST_OUTPUT_LIMIT)
        fields = _fields(data)
        if len(fields) % 2:
            raise ValueError("Truncated CVE Git change output")
        for header, path in zip(fields[::2], fields[1::2], strict=True):
            previous_mode, mode, old, oid, status = header.split(b" ")
            if not previous_mode.startswith(b":"):
                raise ValueError("Invalid CVE Git change header")
            cve = _id(path)
            if status == b"D":
                _object(previous_mode[1:], old)
                if mode != b"000000" or oid != b"0" * 40:
                    raise ValueError("Invalid CVE Git removal")
                blob = None
            elif status in (b"A", b"M"):
                blob = _object(mode, oid)
                if status == b"M":
                    _object(previous_mode[1:], old)
                elif previous_mode != b":000000" or old != b"0" * 40:
                    raise ValueError("Invalid CVE Git addition")
            else:
                raise ValueError("Unexpected CVE Git change type")
            if cve is None:
                continue
            if cve in seen or len(seen) >= MAX_MEMBERS:
                raise ValueError("Duplicate CVE or Git record limit exceeded")
            seen.add(cve)
            if additions is not None and status == b"A":
                additions.add(cve)
            yield cve, blob


class _Batch:
    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        self.process = process
        self.buffer = bytearray()
        self.total = 0
        self.deadline = time.monotonic() + REPLAY_TIMEOUT
        if process.stdin is None or process.stdout is None:
            raise ValueError("CVE Git batch pipes missing")
        self.input = process.stdin
        self.fd = process.stdout.fileno()

    def _fill(self, deadline: float) -> None:
        remaining = min(deadline, self.deadline) - time.monotonic()
        if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
            raise ValueError("CVE Git blob read timed out")
        block = os.read(self.fd, 64 * 1024)
        if not block:
            raise ValueError("Truncated CVE Git blob")
        self.buffer.extend(block)

    def read(self, oid: str) -> bytes:
        deadline = time.monotonic() + OBJECT_TIMEOUT
        self.input.write(oid.encode("ascii") + b"\n")
        self.input.flush()
        while b"\n" not in self.buffer:
            if len(self.buffer) > 128:
                raise ValueError("Invalid CVE Git blob header")
            self._fill(deadline)
        newline = self.buffer.index(b"\n")
        if newline > 128:
            raise ValueError("Invalid CVE Git blob header")
        header = bytes(self.buffer[:newline]).split(b" ")
        del self.buffer[:newline + 1]
        if len(header) != 3 or header[:2] != [oid.encode("ascii"), b"blob"] or not header[2].isdigit():
            raise ValueError("Unexpected CVE Git blob header")
        length = int(header[2])
        self.total += length
        if length > MAX_RECORD or self.total > MAX_UNCOMPRESSED_RECORDS:
            raise ValueError("CVE Git uncompressed size limit exceeded")
        while len(self.buffer) < length + 1:
            self._fill(deadline)
        if self.buffer[length] != 10:
            raise ValueError("Invalid CVE Git blob terminator")
        raw = bytes(self.buffer[:length])
        del self.buffer[:length + 1]
        digest = hashlib.sha1(f"blob {length}\0".encode("ascii") + raw, usedforsecurity=False)
        if digest.hexdigest() != oid:
            raise ValueError("CVE Git blob identity mismatch")
        return raw


def iter_git_records(
    repo: Path, commit: str, prior: str | None = None, *, additions: set[str] | None = None,
) -> Iterator[tuple[bytes | None, str]]:
    """Yield only changed canonical CVE objects, or a full local tree if prior is None.

    A removal is represented as (None, id), never invented REJECTED evidence.
    """
    entries = _entries(repo, commit, prior, additions)
    process = subprocess.Popen(git_args(repo, ["cat-file", "--batch"]), env=git_environment(),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               bufsize=0, start_new_session=True)
    try:
        batch = _Batch(process)
        for cve, oid in entries:
            yield (None if oid is None else batch.read(oid)), cve
        batch.input.close()
        if process.wait(timeout=10) != 0:
            raise ValueError("CVE Git batch read failed")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        if process.stdin is not None:
            process.stdin.close()
        if process.stdout is not None:
            process.stdout.close()
