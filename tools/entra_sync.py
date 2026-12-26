"""Dedicated optional Entra authorization worker; no user or mail credentials."""

from __future__ import annotations

import json
import os
import re
import signal
import time
from pathlib import Path

import httpx
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from beacon.entra_graph import GraphCredential, verify_direct_role
from beacon.entra_settings import EntraSettingsError, EntraStore
from tools.compose_service import ENTRA_SYNC, db_url

CONFIG = Path("/run/beacon/entra-sync-config/service.json")
GRAPH_DIR = "BEACON_RUNTIME_ENTRA_GRAPH_SETTINGS_DIR"


def main() -> int:
    def timeout(*_args: object) -> None:
        raise TimeoutError

    signal.signal(signal.SIGALRM, timeout)
    try:
        store = EntraStore(Path(os.environ[GRAPH_DIR]))
        config = json.loads(CONFIG.read_text())
        password = config["BEACON_RUNTIME_ENTRA_SYNC_DB_PASSWORD"]
        if not isinstance(password, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", password):
            raise ValueError
        engine = create_engine(db_url(ENTRA_SYNC, password), hide_parameters=True, pool_pre_ping=True,
                               connect_args={"connect_timeout": 5,"options": "-c statement_timeout=5000"})
    except (ValueError, KeyError, OSError):
        print("Entra sync unavailable: invalid worker configuration.",
              flush=True)
        return 1
    try:
        with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
            while True:
                try:
                    draft = store.read().draft
                except EntraSettingsError:
                    draft = None
                if draft is None:
                    time.sleep(1)
                    continue
                credential = GraphCredential(draft.client_id, draft.client_secret)
                with engine.begin() as conn:
                    conn.execute(text("SELECT public.entra_graph_heartbeat(:revision)"),
                                 {"revision": draft.revision})
                    target = conn.execute(
                        text("SELECT * FROM public.claim_entra_graph_test(:revision)"),
                        {"revision": draft.revision},
                    ).one_or_none()
                    test = target is not None
                    if not test:
                        target = conn.execute(
                            text("SELECT * FROM public.claim_entra_graph_target(:revision)"),
                            {"revision": draft.revision},
                        ).one_or_none()
                if target is None:
                    time.sleep(1)
                    continue
                try:
                    signal.setitimer(signal.ITIMER_REAL, 12)
                    result = verify_direct_role(
                        client, credential, target.directory, target.application, target.person
                    ) if draft.tenant_id == target.directory else "UNAVAILABLE"
                except TimeoutError:
                    result = "UNAVAILABLE"
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                with engine.begin() as conn:
                    if test:
                        conn.execute(text("SELECT public.finish_entra_graph_test("
                                          ":revision,:activation,:lease,:result)"),
                                     {"revision": draft.revision, "activation": target.activation,
                                      "lease": target.lease, "result": result})
                    else:
                        conn.execute(text("SELECT public.finish_entra_graph_target("
                                          ":revision,:id,:lease,:request,:result)"),
                                     {"revision": draft.revision, "id": target.recipient,
                                      "lease": target.lease,
                                      "request": target.request, "result": result})
                # Avoid retry storms (including 429 responses).
                time.sleep(2 if result == "UNAVAILABLE" else 0.1)
    except (SQLAlchemyError, ValueError, OSError):
        print("Entra sync unavailable: authorization check stopped; no stale proofs will dispatch.",
              flush=True)
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
