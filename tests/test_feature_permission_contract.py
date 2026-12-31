from beacon.feature_permissions import FeatureAccess, allowed_read, normalized_permissions, required_write


def access(*permissions):
    return FeatureAccess(frozenset({"custom"}), frozenset(normalized_permissions(set(permissions))))


def test_read_and_write_are_independent_with_explicit_dependencies():
    reader = access("advisories_read")
    assert allowed_read(reader, "/api/advisories", {})
    assert allowed_read(reader, "/api/msp/overview", {"directory": "true", "include_finding_impact": "false"})
    assert not allowed_read(reader, "/api/msp/overview", {"directory": "true"})
    assert not allowed_read(reader, "/api/assets", {})
    assert not allowed_read(reader, "/api/settings/smtp", {})
    assert not allowed_read(reader, "/api/future", {})
    assert required_write(reader, "POST", "/api/findings/workflow/batch", None) is None
    editor = access("devices_write")
    assert allowed_read(editor, "/api/assets", {})
    assert required_write(editor, "POST", "/api/assets", None) == ("devices_write",)
    assert (
        required_write(editor, "PATCH", "/api/assets/{asset_id}/retirement", "decommission_devices") is None
    )
    assert required_write(editor, "POST", "/api/assets/import/directory/commit", None) is None
    assert required_write(
        access("devices_write", "customers_write"), "POST", "/api/assets/import/directory/commit", None
    ) == ("devices_write", "customers_write")
    assert not allowed_read(editor, "/api/system/accounts", {})
    assert required_write(editor, "PUT", "/api/system/accounts/{principal}/roles", None) is None
    assert required_write(editor, "POST", "/api/sources/msrc", None) is None
    assert allowed_read(access("settings_read"), "/api/sources/msrc", {})
    assert allowed_read(access("settings_read"), "/api/sources/sync-history", {})
    assert not allowed_read(reader, "/api/sources/sync-history", {})


def test_legacy_and_preset_access_preserved():
    assert access("legacy_viewer_read").legacy_read
    assert access("edit_devices").legacy_read
    assert not access("decommission_devices").legacy_read
    technician = FeatureAccess(frozenset({"technician"}), frozenset())
    assert technician.legacy_read and technician.unrestricted_write
    assert required_write(technician, "POST", "/api/other", None) == ()
    assert not access("reports_export").unrestricted_write


def test_about_metadata_available_without_data_or_settings_permissions():
    assert allowed_read(FeatureAccess(frozenset(), frozenset()), "/api/about", {})
    assert not allowed_read(FeatureAccess(frozenset(), frozenset()), "/api/context", {})
