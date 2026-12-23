from __future__ import annotations

import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest

from fortiwatch.entra_settings import ENV_PATH, FILENAME, EntraSettingsError, EntraStore

SECRET = "synthetic-client-secret-A" * 2
ROTATED = "synthetic-client-secret-B" * 2


@pytest.fixture
def store(tmp_path: Path) -> EntraStore:
    directory = tmp_path / "entra"
    directory.mkdir(mode=0o700)
    return EntraStore.from_env({ENV_PATH: str(directory)})


def test_draft_is_private_and_never_implicitly_activates(store: EntraStore) -> None:
    initial = store.save_draft(
        tenant_id=uuid4(), client_id=uuid4(), client_secret=SECRET, expected_revision=None
    )
    assert initial.active is None
    assert initial.draft is not None
    revision = initial.draft.revision
    assert SECRET not in repr(initial)
    assert SECRET not in repr(store.status())
    assert store.directory is not None
    assert stat.S_IMODE((store.directory / FILENAME).stat().st_mode) == 0o600
    restarted = EntraStore(store.directory)
    assert restarted.read() == initial
    with pytest.raises(EntraSettingsError, match="ENTRA_TEST_REQUIRED"):
        restarted.enable(revision)
    assert restarted.mark_tested(revision).active is None
    enabled = restarted.enable(revision)
    assert enabled.active == initial.draft
    assert enabled.activation_id is not None
    assert restarted.enable(revision).activation_id == enabled.activation_id
    assert restarted.read() == enabled


def test_rotation_failure_preserves_working_configuration_and_stale_callbacks_fail(store: EntraStore) -> None:
    tenant, client = uuid4(), uuid4()
    previous = store.save_draft(
        tenant_id=tenant, client_id=client, client_secret=SECRET, expected_revision=None
    )
    assert previous.draft is not None
    original = previous.draft.revision
    store.mark_tested(original)
    store.enable(original)
    staged = store.save_draft(
        tenant_id=tenant, client_id=client, client_secret=ROTATED, expected_revision=original
    )
    assert staged.active is not None
    assert staged.active.client_secret == SECRET
    assert staged.draft is not None
    rotation = staged.draft.revision
    with pytest.raises(EntraSettingsError, match="ENTRA_DRAFT_CHANGED"):
        store.mark_tested(original)
    with pytest.raises(EntraSettingsError, match="ENTRA_TEST_REQUIRED"):
        store.enable(rotation)
    assert store.read() == staged
    store.mark_tested(rotation)
    with patch.object(EntraStore, "_write", side_effect=OSError("simulated storage failure")):
        with pytest.raises(EntraSettingsError, match="ENTRA_SETTINGS_UNAVAILABLE"):
            store.enable(rotation)
    assert store.read().active == staged.active
    replaced = store.enable(rotation)
    assert replaced.active is not None
    assert replaced.active.client_secret == ROTATED
    assert replaced.activation_id != staged.activation_id
    assert store.directory is not None
    assert SECRET not in (store.directory / FILENAME).read_text()


def test_blank_secret_reuses_exact_identity_only_and_tenant_pinned_on_first_activation(
    store: EntraStore,
) -> None:
    tenant, client = uuid4(), uuid4()
    initial = store.save_draft(
        tenant_id=tenant, client_id=client, client_secret=SECRET, expected_revision=None
    )
    assert initial.draft is not None
    version = initial.draft.revision
    with pytest.raises(EntraSettingsError, match="ENTRA_SECRET_REQUIRED"):
        store.save_draft(tenant_id=tenant, client_id=uuid4(), expected_revision=version)
    saved = store.save_draft(tenant_id=tenant, client_id=client, client_secret="", expected_revision=version)
    assert saved.draft is not None
    assert saved.draft.client_secret == SECRET
    version = saved.draft.revision
    store.mark_tested(version)
    store.enable(version)
    disabled = store.disable(version)
    assert disabled.active is None and disabled.activation_id is None and disabled.pinned_tenant_id == tenant
    assert disabled.draft is not None
    with pytest.raises(EntraSettingsError, match="ENTRA_DRAFT_CHANGED"):
        store.mark_tested(version)
    with pytest.raises(EntraSettingsError, match="ENTRA_TENANT_LOCKED"):
        store.save_draft(
            tenant_id=uuid4(),
            client_id=uuid4(),
            client_secret=ROTATED,
            expected_revision=disabled.draft.revision,
        )


def test_concurrent_drafts_use_optimistic_revision_check(store: EntraStore) -> None:
    tenant, client = uuid4(), uuid4()

    def save() -> str:
        try:
            store.save_draft(tenant_id=tenant, client_id=client, client_secret=SECRET, expected_revision=None)
            return "OK"
        except EntraSettingsError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: save(), range(2))) == ["ENTRA_DRAFT_CHANGED", "OK"]


def test_deployment_managed_overrides_saved_settings(store: EntraStore) -> None:
    store.save_draft(tenant_id=uuid4(), client_id=uuid4(), client_secret=SECRET, expected_revision=None)
    deployment = EntraStore(store.directory, installation_managed=True)
    assert deployment.read().draft is None
    assert deployment.status()["source"] == "deployment"
    assert deployment.status()["can_manage"] is False
    with pytest.raises(EntraSettingsError, match="ENTRA_DEPLOYMENT_MANAGED"):
        deployment.disable(uuid4())


def test_insecure_storage_fails_closed(store: EntraStore, tmp_path: Path) -> None:
    assert store.directory is not None
    store.directory.chmod(0o755)
    assert store.status()["can_manage"] is False
    with pytest.raises(EntraSettingsError, match="ENTRA_SETTINGS_UNAVAILABLE"):
        store.save_draft(tenant_id=uuid4(), client_id=uuid4(), client_secret=SECRET, expected_revision=None)
    store.directory.chmod(0o700)
    target = tmp_path / "unrelated.json"
    target.write_text("unchanged")
    (store.directory / FILENAME).symlink_to(target)
    with pytest.raises(EntraSettingsError, match="ENTRA_SETTINGS_UNAVAILABLE"):
        store.read()
    assert target.read_text() == "unchanged"


def test_corrupt_storage_does_not_report_secrets_or_silently_reset(store: EntraStore) -> None:
    assert store.directory is not None
    path = store.directory / FILENAME
    path.write_text(SECRET)
    path.chmod(0o600)
    with pytest.raises(EntraSettingsError, match="^ENTRA_SETTINGS_UNAVAILABLE$"):
        store.read()
    with pytest.raises(EntraSettingsError, match="^ENTRA_SETTINGS_UNAVAILABLE$"):
        store.save_draft(tenant_id=uuid4(), client_id=uuid4(), client_secret=ROTATED, expected_revision=None)
    assert path.read_text() == SECRET
