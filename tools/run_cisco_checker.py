"""One bounded, opt-in Cisco enrichment pass. Run under a systemd user timer."""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from uuid import UUID

import httpx
from sqlalchemy import Engine, create_engine, select

from fortiwatch.cisco_checker import Checker, Deferred, instant
from fortiwatch.cisco_first_fixed import Scope, cache_dir, cached, scope_for, source_fix
from fortiwatch.cisco_fix_reference import load_first_fixed_reference
from fortiwatch.cisco_matching import cisco_finding_metadata
from fortiwatch.cisco_source import cisco_tracking
from fortiwatch.db import AdvisoryRevision
from fortiwatch.findings import list_findings
from fortiwatch.inventory import TrustedPrincipal
from fortiwatch.production_guard import verify_production_database
from tools.run_prod_worker import WorkerSettings, authorized_customer_ids


def pending(
    engine: Engine, principal: TrustedPrincipal, tenants: tuple[UUID, ...], end: float
) -> Iterator[tuple[Scope, dict[str, object]]]:
    seen: set[Scope] = set()
    for tenant in tenants:
        for offset in range(0, 10001, 100):
            if time.monotonic() >= end:
                return
            rows = list_findings(
                engine,
                principal,
                tenant,
                vendor="cisco",
                match_state="AFFECTED",
                software=(("cisco", "asa"), ("cisco", "ftd")),
                offset=offset,
            )
            for row in rows:
                scope = scope_for(row)
                if not scope or scope in seen or time.monotonic() >= end:
                    continue
                seen.add(scope)
                if "cisco_first_fixed" in row or cached(scope)[1]:
                    continue
                with engine.connect() as conn:
                    raw = conn.scalar(
                        select(AdvisoryRevision.raw_evidence).where(
                            AdvisoryRevision.vendor == "cisco",
                            AdvisoryRevision.vendor_advisory_id == scope.advisory,
                            AdvisoryRevision.content_sha256 == scope.revision,
                        )
                    )
                if not raw or hashlib.sha256(raw).hexdigest() != scope.revision:
                    continue
                try:
                    _, tracking = cisco_tracking(raw, scope.advisory.lower())
                    if (
                        not tracking.get("version")
                        or instant(tracking.get("initial_release_date")).year < 2022
                        or instant(tracking.get("current_release_date"))
                        < instant(tracking.get("initial_release_date"))
                    ):
                        continue
                    source = cisco_finding_metadata(raw, scope.advisory)
                    reference = None
                    if source.first_fixed_reference:
                        with engine.connect() as conn:
                            reference = load_first_fixed_reference(conn, source)
                    if source_fix(scope, source, reference)[1]:
                        yield scope, tracking
                except (ValueError, TypeError, OverflowError, RecursionError):
                    continue
            if len(rows) < 100:
                break


def save(name: str, data: dict[str, object]) -> None:
    with tempfile.NamedTemporaryFile(dir=cache_dir(), mode="w", delete=False) as out:
        json.dump(data, out)
    os.replace(out.name, cache_dir() / name)


def run(engine: Engine, settings: WorkerSettings, checker: Checker) -> int:
    return consume(lambda end: authorized_pending(engine, settings, end), checker)


def authorized_pending(
    engine: Engine, settings: WorkerSettings, end: float,
) -> Iterator[tuple[Scope, dict[str, object]]]:
    principal = TrustedPrincipal(settings.principal_id)
    allowed = authorized_customer_ids(engine, principal)
    tenants = (
        allowed
        if settings.all_authorized_customers
        else tuple(t for t in allowed if t == settings.tenant_id)
    )
    yield from pending(engine, principal, tenants, end)


def consume(
    candidates: Callable[[float], Iterator[tuple[Scope, dict[str, object]]]], checker: Checker,
    *, interval: int = 0,
) -> int:
    root = cache_dir()
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise RuntimeError("private cache directory required")
    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        retry = root / "retry"
        state = json.loads(retry.read_bytes()) if retry.exists() else {}
        if time.time() < state.get("after", 0):
            return 0
        checkpoint = root / "pass"
        if interval:
            if checkpoint.exists() and time.time() < json.loads(checkpoint.read_bytes())["after"]:
                return 0
            save("pass", {"after": time.time() + interval})
        end = time.monotonic() + 45
        calls = 0
        for scope, tracking in candidates(end):
            if time.monotonic() >= end:
                break
            if interval and cached(scope)[1]:
                continue
            try:
                calls += 1
                version = checker.lookup(scope, tracking)
            except (Deferred, httpx.HTTPError, ValueError, TypeError, OverflowError) as exc:
                delay = max(
                    min(21600, state.get("delay", 150) * 2), exc.delay if isinstance(exc, Deferred) else 0
                )
                save("retry", {"after": time.time() + delay, "delay": delay})
                return calls
            retry.unlink(missing_ok=True)
            state = {}
            save(
                scope.key,
                {"key": scope.key, "version": version, "expires": time.time() + (86400 if version else 3600)},
            )
            if interval:
                save("success", {"at": time.time(), "confirmed": version is not None})
            if calls >= 8:
                break
            time.sleep(1)
        return calls


def main() -> None:
    directory = os.getenv("CREDENTIALS_DIRECTORY")
    if not directory or not (path := Path(directory) / "fw-cisco").is_file():
        return
    logging.disable(logging.CRITICAL)
    values = json.loads(path.read_bytes())
    if not isinstance(values, list) or len(values) != 2 or not all(isinstance(v, str) and v for v in values):
        raise ValueError("invalid credential")
    settings = WorkerSettings.from_env()
    engine = create_engine(settings.database_url, hide_parameters=True)
    try:
        verify_production_database(engine)
        with httpx.Client(trust_env=False, headers={"Accept-Encoding": "identity"}) as client:
            run(engine, settings, Checker(client, (values[0], values[1])))
    finally:
        engine.dispose()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(
            "Cisco Checker deferred. Check local configuration and service availability."
        ) from None
