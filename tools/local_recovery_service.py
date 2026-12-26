"""Host-operated private recovery delivery and egress-free metadata cleanup."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from beacon.account_invitations import deliver_invitation_one
from beacon.local_recovery import _validate_origin
from beacon.local_recovery_mail import (
    deliver_account_security_notice_one,
    deliver_bootstrap_enrollment_one,
    deliver_bootstrap_reset_one,
    deliver_managed_enrollment_one,
    deliver_managed_reset_one,
)
from beacon.smtp_delivery import SMTPConfigurationError, SMTPDeliveryError, SMTPSettings
from beacon.smtp_settings import load_gui_smtp_settings
from tools.compose_service import RECOVERY_CLEANUP, RECOVERY_MAIL, db_url, secret
from tools.smtp_delivery import _deadline

CONFIG = Path("/run/beacon/recovery-config/service.json")
MAIL_FUNCS = (
    "public.claim_account_invitation(text)",
    "public.finish_account_invitation(uuid,text,text)",
    "public.claim_account_security_notice()",
    "public.claim_local_reset_mail(text)",
    "public.finish_local_reset_mail(uuid,text,text)",
    "public.claim_local_enrollment_mail(text)",
    "public.finish_local_enrollment_mail(uuid,text,text)",
    "public.resolve_local_reset_intake()",
    "public.signal_local_recovery_worker(text)",
    "public.claim_bootstrap_enrollment_mail(text)",
    "public.finish_bootstrap_enrollment_mail(uuid,text,text)",
    "public.resolve_bootstrap_reset_intake()",
    "public.claim_bootstrap_reset_mail(text)",
    "public.finish_bootstrap_reset_mail(uuid,text,text)",
    "public.signal_bootstrap_recovery_worker(text)",
)
CLEANUP_FUNC = "public.prune_local_recovery()"
CLEANUP_FUNCS = (CLEANUP_FUNC, "public.prune_account_invitations()", "public.prune_local_recovery_intake()",
                 "public.cleanup_bootstrap_recovery()", "public.prune_bootstrap_reset_mail()",
                 "public.prune_account_security_notices()", "public.prune_assignment_notices()",
                 "public.prune_expired_auth_sessions()", "public.prune_report_mail()")


def _read_credential(key: str) -> str:
    if CONFIG.exists():
        data = json.loads(CONFIG.read_text())
        os.environ[key] = data[key]
    return secret(key)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("worker", "status", "cleanup", "cleanup-status"))
    mode = parser.parse_args().command
    cleanup = mode.startswith("cleanup")
    settings = None
    origin = ""
    recovery_mode = os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED", "0")
    if not cleanup and recovery_mode not in {"1", "auto"}:
        print(json.dumps({"local_recovery_mail": "disabled"}))
        return 0
    if (not cleanup and recovery_mode == "auto" and not CONFIG.exists()
            and not os.environ.get("BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD")):
        print(json.dumps({"local_recovery_mail": "not_configured"}), flush=True)
        return 0
    if cleanup and not CONFIG.exists() and not os.environ.get("BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD"):
        print(json.dumps({"local_recovery_cleanup": "not_configured"}), flush=True)
        if mode == "cleanup":
            # A legacy source install without credentials has never enabled this queue.
            # Stay inert until the container is recreated with credentials; no DB or SMTP I/O.
            while True:
                time.sleep(3600)
        return 0
    component = "local_recovery_cleanup" if cleanup else "local_recovery_mail"
    try:
        if not cleanup:
            if recovery_mode == "auto":
                try:
                    settings = load_gui_smtp_settings(os.environ)
                except SMTPConfigurationError:
                    settings = None
            else:
                settings = SMTPSettings.from_env(os.environ)
            if settings is None and (recovery_mode != "auto" or mode.endswith("status")):
                raise ValueError("SMTP not configured")
            origin = _validate_origin(os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ""))
        key = (
            "BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD"
            if cleanup
            else "BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD"
        )
        password = _read_credential(key)
        role = RECOVERY_CLEANUP if cleanup else RECOVERY_MAIL
        engine = create_engine(
            db_url(role, password), hide_parameters=True, pool_pre_ping=True,
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000"},
        )
        try:
            with engine.connect() as conn:
                funcs = CLEANUP_FUNCS if cleanup else MAIL_FUNCS
                denied = MAIL_FUNCS if cleanup else CLEANUP_FUNCS
                capability = text("SELECT has_function_privilege(current_user, :signature, 'EXECUTE')")
                if not all(conn.scalar(capability, {"signature": f}) for f in funcs) or any(
                    conn.scalar(capability, {"signature": f}) for f in denied
                ):
                    raise ValueError("Incorrect recovery database capabilities")
            print(json.dumps({component: "ready"}), flush=True)
            if mode.endswith("status"):
                return 0
            while True:
                if cleanup:
                    with engine.begin() as conn:
                        for signature in CLEANUP_FUNCS:
                            conn.execute(text(f"SELECT {signature}"))
                    time.sleep(15)
                else:
                    if recovery_mode == "auto":
                        try:
                            settings = load_gui_smtp_settings(os.environ)
                        except SMTPConfigurationError:
                            settings = None
                        if settings is None:
                            time.sleep(2)
                            continue
                    assert settings is not None
                    with engine.begin() as conn:
                        conn.execute(text("SELECT public.signal_local_recovery_worker(:origin)"),
                                     {"origin": origin})
                        conn.execute(text("SELECT public.resolve_local_reset_intake()"))
                    with _deadline(30):
                        verification = deliver_managed_enrollment_one(
                            engine, settings=settings, configured_origin=origin,
                        )
                    with _deadline(30):
                        reset = deliver_managed_reset_one(engine, settings=settings, configured_origin=origin)
                    with engine.begin() as conn:
                        conn.execute(text("SELECT public.signal_bootstrap_recovery_worker(:origin)"),
                                     {"origin": origin})
                    with _deadline(30):
                        boot_verify = deliver_bootstrap_enrollment_one(
                            engine, settings=settings, configured_origin=origin,
                        )
                    with _deadline(30):
                        boot_reset = deliver_bootstrap_reset_one(
                            engine, settings=settings, configured_origin=origin,
                        )
                    with _deadline(30):
                        notice = deliver_account_security_notice_one(engine, settings=settings)
                    with _deadline(30):
                        invite = deliver_invitation_one(engine, settings=settings, configured_origin=origin)
                    outcomes = (verification, reset, boot_verify, boot_reset, notice, invite)
                    if all(status is None for status in outcomes):
                        time.sleep(2)
        finally:
            engine.dispose()
    except (SMTPConfigurationError, SMTPDeliveryError, SQLAlchemyError, ValueError, OSError, KeyError):
        print(json.dumps({component: "unavailable"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
