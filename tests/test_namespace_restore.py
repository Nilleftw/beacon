"""Namespace migration never edits data archive contents."""

import subprocess

import pytest

from tools.namespace_restore import restore_namespace_dump, translate_metadata


def test_metadata_conversion_qualified_functions_and_context():
    sql = (
        b"ALTER FUNCTION public.previous_check_active_asset_site() OWNER TO previous_owner;\n"
        b"CREATE POLICY scope ON public.assets TO previous_app "
        b"USING (tenant_id=NULLIF(current_setting('previous.tenant_id',true),'')::uuid);"
    )
    migrated = translate_metadata(sql, "previous")
    assert b"public.beacon_check_active_asset_site()" in migrated
    assert b"OWNER TO beacon_owner" in migrated
    assert b"TO beacon_app" in migrated
    assert b"'beacon.tenant_id'" in migrated


def test_unknown_source_identifier_fails_closed():
    with pytest.raises(ValueError):
        translate_metadata(b"GRANT SELECT ON assets TO previous_unexpected;", "previous")
    with pytest.raises(ValueError):
        translate_metadata(b"SELECT 1;", "previous';drop schema public;")


def test_archive_data_is_never_translated(monkeypatch):
    archive = b"PGDMP synthetic fixture containing previous_owner as user content"
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        if "--file=-" in args:
            return subprocess.CompletedProcess(args, 0, stdout=b"ALTER TABLE assets OWNER TO previous_owner;")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr("tools.namespace_restore.subprocess.run", run)
    restore_namespace_dump(archive, "previous", {"PGUSER": "beacon_owner"})
    data_call = next(kwargs for args, kwargs in calls if "--section=data" in args)
    assert data_call["input"] == archive
    schema_calls = [kwargs["input"] for args, kwargs in calls if args[0] == "psql"]
    assert schema_calls == [b"ALTER TABLE assets OWNER TO beacon_owner;"] * 2
