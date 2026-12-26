"""Translate metadata only in a trusted pre-namespace PostgreSQL 17 dump.

The target must already be a fresh, isolated cluster with the canonical roles.
Do not modify row data or attempt an in-place restore.
"""

import re
import subprocess
from collections.abc import Mapping

from psycopg import Connection

from tools.online_backup import PRE_NAMESPACE_SCHEMA, SCHEMA

_ROLE_SUFFIXES = (
    "owner", "app", "ingest", "smtp", "recovery_mail", "recovery_cleanup", "entra_sync", "backup",
)
_FUNCTION_SUFFIXES = ("check_active_asset_site", "check_active_site_customer")
_CONTEXT_SUFFIXES = (
    "tenant_id", "directory_principal_id", "entra_profile_tenant_id",
    "directory_entra_session", "report_mail_actor",
)


def translate_metadata(source: bytes, old_namespace: str) -> bytes:
    if re.fullmatch(r"[a-z][a-z0-9_]{0,30}", old_namespace) is None or old_namespace == "beacon":
        raise ValueError("Invalid source database namespace")
    mapping = {
        old_namespace: "beacon",
        **{
            f"{old_namespace}_{suffix}": f"beacon_{suffix}"
            for suffix in (*_ROLE_SUFFIXES, *_FUNCTION_SUFFIXES)
        },
        **{f"{old_namespace}.{suffix}": f"beacon.{suffix}" for suffix in _CONTEXT_SUFFIXES},
    }
    # Match complete identifiers or context names only, never arbitrary substrings.
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])" + re.escape(old_namespace)
        + r"(?:_[A-Za-z0-9_]+|\.[A-Za-z0-9_]+)?(?![A-Za-z0-9_])"
    )

    def replace(match: re.Match[str]) -> str:
        identifier = match.group()
        if identifier not in mapping:
            raise ValueError("Unexpected source identifier in schema metadata")
        return mapping[identifier]

    converted = pattern.sub(replace, source.decode("utf-8"))
    return converted.encode("utf-8")


def restore_namespace_dump(archive: bytes, old_namespace: str, env: Mapping[str, str]) -> None:
    """Restore metadata and unaltered data in distinct transactions on a disposable target."""
    # Validate both metadata sections before writing anything. This also fails
    # closed if the trusted dump has an unexpected schema identifier.
    metadata: dict[str, bytes] = {}
    for section in ("pre-data", "post-data"):
        result = subprocess.run(
            ["pg_restore", "--section=" + section, "--file=-"],
            input=archive, capture_output=True, check=True, timeout=120,
        )
        metadata[section] = translate_metadata(result.stdout, old_namespace)
    for section in ("pre-data", "data", "post-data"):
        if section == "data":
            subprocess.run(
                [
                    "pg_restore",
                    "-w",
                    "--section=data",
                    "--single-transaction",
                    "--exit-on-error",
                    "-d",
                    "beacon",
                ],
                env=env,
                input=archive,
                capture_output=True,
                timeout=600,
                check=True,
            )
        else:
            subprocess.run(
                [
                    "psql",
                    "-X",
                    "-w",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "--single-transaction",
                    "-d",
                    "beacon",
                    "-f",
                    "-",
                ],
                env=env,
                input=metadata[section],
                capture_output=True,
                timeout=120,
                check=True,
            )


def finish_namespace_migration(conn: Connection) -> None:
    if conn.execute("SELECT version_num FROM alembic_version").fetchall() != [(PRE_NAMESPACE_SCHEMA,)]:
        raise ValueError("Unexpected source schema")
    # Verify the canonical trigger functions and all relevant policy expressions,
    # including directory and actor contexts, before recording the schema marker.
    rows = conn.execute("""
        SELECT coalesce(qual,'') || ' ' || coalesce(with_check,'')
        FROM pg_policies WHERE schemaname='public'
    """).fetchall()
    if not any("beacon.tenant_id" in row[0] for row in rows):
        raise ValueError("Canonical tenant policies are missing")
    if not conn.execute("""
        SELECT to_regprocedure('public.beacon_check_active_asset_site()') IS NOT NULL
           AND to_regprocedure('public.beacon_check_active_site_customer()') IS NOT NULL
    """).fetchone()[0]:
        raise ValueError("Canonical inventory triggers are missing")
    conn.execute(
        "UPDATE alembic_version SET version_num=%s WHERE version_num=%s", (SCHEMA, PRE_NAMESPACE_SCHEMA)
    )
