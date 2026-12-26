"""Operate the opt-in PostgreSQL queue for fixed SMTP diagnostics."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import FrameType
from uuid import uuid4

from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from beacon.assignment_notifications import deliver_assignment_notice_one
from beacon.external_contacts import deliver_external_alert_one, deliver_verification_one
from beacon.finding_alerts import deliver_finding_alert_one
from beacon.global_advisory_recipients import (
    deliver_global_advisory_one,
    deliver_global_invite_one,
    deliver_global_verification_one,
)
from beacon.personal_advisories import deliver_entra_code_one, deliver_personal_advisory_one
from beacon.report_mail import deliver_report_mail_one
from beacon.smtp_delivery import SMTPConfigurationError, SMTPDeliveryError
from beacon.smtp_settings import load_smtp_settings
from beacon.smtp_test_queue import enqueue_test, process_test_one, queue_counts
from tools.compose_service import SMTP, db_url, secret

CONFIG = Path("/run/beacon/smtp-config/service.json")


@contextmanager
def _deadline(seconds: float) -> Iterator[None]:
    def expire(_signum: int, _frame: FrameType | None) -> None:
        raise SMTPDeliveryError("SMTP_TIMEOUT", outcome="uncertain")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("status", "enqueue", "worker"))
    args = parser.parse_args()
    try:
        settings = load_smtp_settings(os.environ)
        if settings is None and (
            args.command != "worker" or not os.environ.get("BEACON_RUNTIME_SMTP_SETTINGS_DIR")
        ):
            print(json.dumps({"smtp": "disabled"}))
            return 0 if args.command == "status" else 1
        if CONFIG.exists():
            os.environ["BEACON_RUNTIME_SMTP_DB_PASSWORD"] = json.loads(CONFIG.read_text())[
                "BEACON_RUNTIME_SMTP_DB_PASSWORD"
            ]
        if args.command == "worker" and not os.environ.get("BEACON_RUNTIME_SMTP_DB_PASSWORD"):
            # Older source installations have no queue role until upgraded.
            print(json.dumps({"smtp": "unavailable", "code": "SMTP_QUEUE_NOT_PROVISIONED"}))
            return 0
        engine = create_engine(
            db_url(SMTP, secret("BEACON_RUNTIME_SMTP_DB_PASSWORD")), hide_parameters=True, pool_pre_ping=True,
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000"},
        )
        try:
            if args.command == "status":
                print(json.dumps({"smtp": "configured", "queue": queue_counts(engine)}))
                return 0
            if args.command == "enqueue":
                # A noninteractive pipe is useful for scripted disposable verification.
                address = (getpass.getpass("Diagnostic recipient: ")
                           if sys.stdin.isatty() else sys.stdin.readline(256))
                enqueue_test(engine, uuid4(), address.rstrip("\r\n"))
                print(json.dumps({"smtp": "queued"}))
                return 0
            heartbeat = os.environ.get("BEACON_RUNTIME_SMTP_HEARTBEAT_DIR")
            next_check = 0.0
            while True:
                if heartbeat and time.monotonic() >= next_check:
                    # Check the dedicated queue grant without contacting a relay.
                    queue_counts(engine)
                    (Path(heartbeat) / "ready").touch(mode=0o600)
                    next_check = time.monotonic() + 10
                if os.environ.get("BEACON_RUNTIME_SMTP_SETTINGS_DIR"):
                    try:
                        settings = load_smtp_settings(os.environ)
                    except SMTPConfigurationError:
                        settings = None
                with _deadline(30):
                    completed = process_test_one(engine, settings)
                    origin = os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", "")
                    contact_completed = (None if completed is not None
                                         else deliver_verification_one(engine, settings, origin))
                    alert_completed = (None if completed is not None or contact_completed is not None
                                       else deliver_finding_alert_one(engine, settings, origin=origin))
                    external_completed = (None if any((completed, contact_completed, alert_completed))
                                          else deliver_external_alert_one(engine, settings, origin))
                    personal_completed = (None if any((completed, contact_completed, alert_completed,
                                                      external_completed))
                                          else (deliver_entra_code_one(engine, settings, origin)
                                                or deliver_personal_advisory_one(engine, settings, origin)))
                    assignment_completed = (None if any((completed,contact_completed,alert_completed,
                                                         external_completed,personal_completed))
                                            else deliver_assignment_notice_one(engine,settings,origin))
                    report_completed = (None if any((completed, contact_completed, alert_completed,
                                                        external_completed,personal_completed,
                                                        assignment_completed))
                                        else deliver_report_mail_one(engine, settings))
                    global_completed = (None if any((completed, contact_completed, alert_completed,
                                                        external_completed, personal_completed,
                                                        assignment_completed, report_completed))
                                        else (deliver_global_verification_one(engine, settings, origin)
                                              or deliver_global_invite_one(engine, settings, origin)
                                              or deliver_global_advisory_one(engine, settings, origin)))
                if not any((completed, contact_completed, alert_completed, external_completed,
                            personal_completed, assignment_completed, report_completed, global_completed)):
                    time.sleep(2)
        finally:
            engine.dispose()
    except (SMTPConfigurationError, SMTPDeliveryError) as exc:
        print(json.dumps({"smtp": "unavailable", "code": str(exc)}))
        return 1
    except (SQLAlchemyError, ValueError, OSError, KeyError, EOFError):
        print(json.dumps({"smtp": "unavailable", "code": "SMTP_QUEUE_UNAVAILABLE"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
