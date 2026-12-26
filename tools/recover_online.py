"""Offline recovery into a newly initialized, otherwise unused prebuilt cluster."""

import getpass
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import psycopg
from psycopg import sql

from fortiwatch.global_advisory_recipients import QUARANTINE as GLOBAL_QUARANTINE
from tools.online_backup import MAX_PACKAGE, SCHEMA, unpack

ROLES = {
    "fortiwatch_app": "APP",
    "fortiwatch_ingest": "SOURCE",
    "fortiwatch_smtp": "SMTP",
    "fortiwatch_recovery_mail": "RECOVERY_MAIL",
    "fortiwatch_recovery_cleanup": "RECOVERY_CLEANUP",
    "fortiwatch_entra_sync": "ENTRA_SYNC",
    "beacon_backup": "BACKUP",
}

QUARANTINE = """
DELETE FROM auth_sessions;
DELETE FROM account_security_notices;
DELETE FROM smtp_test_outbox;
DELETE FROM report_mail_jobs;
DELETE FROM local_reset_intake;
DELETE FROM bootstrap_reset_intake;
DELETE FROM local_reset_mail_jobs;
DELETE FROM local_enrollment_mail_jobs;
DELETE FROM bootstrap_reset_mail_job;
DELETE FROM bootstrap_enrollment_mail_job;
DELETE FROM local_recovery_challenges;
DELETE FROM bootstrap_recovery_challenges;
DELETE FROM personal_advisory_tokens;
DELETE FROM external_notification_tokens;
UPDATE account_invitations SET digest=NULL, status='CANCELLED'
 WHERE status IN ('PENDING','RUNNING','ACCEPTED','UNCERTAIN','FAILED');
UPDATE personal_advisory_subscriptions SET enabled=false;
UPDATE finding_alert_subscriptions SET enabled=false;
UPDATE assignment_notice_preferences SET enabled=false;
UPDATE external_notification_contacts SET enabled=false, verification_status='CANCELLED'
 WHERE verification_status IN ('PENDING','RUNNING');
UPDATE external_notification_contacts SET enabled=false;
UPDATE personal_advisory_jobs SET status='CANCELLED' WHERE status IN ('PENDING','RUNNING');
UPDATE finding_alert_jobs SET status='CANCELLED' WHERE status IN ('PENDING','RUNNING');
UPDATE assignment_notices SET mail_status='CANCELLED' WHERE mail_status IN ('PENDING','RUNNING');
UPDATE notification_outbox SET status='FAILED' WHERE status IN ('PENDING','RUNNING');
UPDATE entra_sync_context SET graph_enabled=false, graph_test_result=NULL;
UPDATE entra_advisory_accounts SET approved=false, eligible=false, sync_requested=false,
 graph_proof_until=NULL, digest=NULL, pending=NULL;
""" + GLOBAL_QUARANTINE


def recover(blob, password, master, review, host="db", port=5432):
    ids, parts = unpack(blob, password)
    values = json.loads(master.read_text())
    values.update(ids)
    if any(review.iterdir()):
        raise ValueError
    owner = values["FW_OWNER_DB_PASSWORD"]
    with psycopg.connect(
        host=host,
        port=port,
        user="fortiwatch_owner",
        password=owner,
        dbname="fortiwatch",
        connect_timeout=5,
        autocommit=True,
    ) as conn:
        if (
            conn.info.server_version // 10000 != 17
            or conn.execute(r"""
          SELECT 1 FROM pg_roles WHERE rolname NOT LIKE 'pg\_%' AND rolname <> current_user
          UNION ALL SELECT 1 FROM pg_namespace WHERE nspname NOT LIKE 'pg\_%'
            AND nspname NOT IN ('information_schema','public')
          UNION ALL SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace
          UNION ALL SELECT 1 FROM pg_proc WHERE pronamespace='public'::regnamespace
          UNION ALL SELECT 1 FROM pg_database
            WHERE datname NOT IN ('postgres','fortiwatch','template0','template1')
        """).fetchone()
        ):
            raise ValueError
        with conn.transaction():
            for role in ROLES:
                conn.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOINHERIT").format(sql.Identifier(role)))
        subprocess.run(
            ["pg_restore", "-w", "--single-transaction", "--exit-on-error", "-d", "fortiwatch"],
            env=dict(
                PATH=os.environ["PATH"],
                PGHOST=host,
                PGPORT=str(port),
                PGUSER="fortiwatch_owner",
                PGPASSWORD=owner,
            ),
            input=parts.pop("database.dump"),
            capture_output=True,
            timeout=600,
            check=True,
        )
        with conn.transaction():
            if conn.execute("SELECT version_num FROM alembic_version").fetchall() != [(SCHEMA,)]:
                raise ValueError
            row = conn.execute(
                """UPDATE bootstrap_local_credential SET tombstone_hash=%s, change_key_digest=%s
               WHERE principal_id=%s AND workspace_id=%s AND state='ACTIVE' AND auth_mode='local'
               AND initial_hash IS DISTINCT FROM password_hash RETURNING principal_id""",
                (
                    values["FW_OPERATOR_HASH"],
                    hashlib.sha256(values["FW_CHANGE_KEY"].encode()).digest(),
                    ids["FW_OPERATOR_ID"],
                    ids["FW_TENANT_ID"],
                ),
            ).fetchone()
            if (
                not row
                or not conn.execute(
                    "SELECT 1 FROM msp_grants WHERE principal_id=%s AND role='analyst'",
                    (ids["FW_EVALUATOR_ID"],),
                ).fetchone()
            ):
                raise ValueError
            conn.execute(QUARANTINE)
            for name, content in parts.items():
                target = review / name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(content)
            temp = master.with_suffix(".recover")
            with temp.open("x") as stream:
                stream.write(json.dumps(values))
            temp.replace(master)
            for role, key in ROLES.items():
                options = " BYPASSRLS CONNECTION LIMIT 2" if key == "BACKUP" else ""
                conn.execute(
                    sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}" + options).format(
                        sql.Identifier(role), sql.Literal(values["FW_" + key + "_DB_PASSWORD"])
                    )
                )


if __name__ == "__main__":
    os.umask(0o077)
    if (
        not sys.stdin.isatty()
        or input("Type RESTORE NEW to confirm an isolated, empty project: ") != "RESTORE NEW"
    ):
        sys.exit("Cancelled")
    try:
        with Path("/input.backup").open("rb") as source:
            recover(
                source.read(MAX_PACKAGE + 1),
                getpass.getpass("Backup passphrase: "),
                Path("/bootstrap/installation.json"),
                Path("/review"),
            )
    except Exception:
        sys.exit(
            "Recovery refused or incomplete. Keep services stopped. Retry on a new target."
        )
    print("Database recovered. Files quarantined in recovery_review. Follow the offline recovery guide.")
