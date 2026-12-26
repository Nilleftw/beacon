"""Private, installation-wide Entra setup state.

The app owns a dedicated 0700 directory on a persistent local volume. Files
are 0600; no live configuration or Compose credentials are rewritten here.
"""

from __future__ import annotations

import fcntl
import json
import os
import stat
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from uuid import UUID, uuid4

ENV_PATH = "BEACON_RUNTIME_ENTRA_SETTINGS_DIR"
FILENAME = "settings.json"
LOCKNAME = ".settings.lock"
MAX_BYTES = 64 * 1024


class EntraSettingsError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _uuid(value: UUID | str) -> UUID:
    try:
        result = value if isinstance(value, UUID) else UUID(value)
        if result.int:
            return result
    except (ValueError, AttributeError, TypeError):
        pass
    raise EntraSettingsError("ENTRA_INVALID_SETTINGS") from None


def _secret(value: str) -> str:
    if isinstance(value, str) and 32 <= len(value) <= 4096 and all(33 <= ord(c) <= 126 for c in value):
        return value
    raise EntraSettingsError("ENTRA_INVALID_SETTINGS")


@dataclass(frozen=True)
class EntraRegistration:
    revision: UUID
    tenant_id: UUID
    client_id: UUID
    client_secret: str = field(repr=False)

    def public(self) -> dict[str, object]:
        return {
            "revision": str(self.revision),
            "tenant_id": str(self.tenant_id),
            "client_id": str(self.client_id),
            "secret_set": True,
        }


@dataclass(frozen=True)
class EntraState:
    draft: EntraRegistration | None = None
    tested_revision: UUID | None = None
    active: EntraRegistration | None = None
    pinned_tenant_id: UUID | None = None
    activation_id: UUID | None = None


def _registration(data: object) -> EntraRegistration | None:
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) != {"revision", "tenant_id", "client_id", "client_secret"}:
        raise ValueError
    return EntraRegistration(
        _uuid(data["revision"]),
        _uuid(data["tenant_id"]),
        _uuid(data["client_id"]),
        _secret(data["client_secret"]),
    )


def _deserialize(data: object) -> EntraState:
    if (
        not isinstance(data, dict)
        or set(data) != {"format", "draft", "tested_revision", "active", "pinned_tenant_id", "activation_id"}
        or type(data["format"]) is not int
        or data["format"] != 1
    ):
        raise ValueError
    draft = _registration(data["draft"])
    active = _registration(data["active"])
    tested = _uuid(data["tested_revision"]) if data["tested_revision"] is not None else None
    pin = _uuid(data["pinned_tenant_id"]) if data["pinned_tenant_id"] is not None else None
    activation = _uuid(data["activation_id"]) if data["activation_id"] is not None else None
    if (
        (active is None) != (activation is None)
        or tested is not None
        and (draft is None or tested != draft.revision)
        or active is not None
        and active.tenant_id != pin
        or pin is not None
        and draft is not None
        and draft.tenant_id != pin
        or draft is not None
        and active is not None
        and draft.revision == active.revision
        and draft != active
    ):
        raise ValueError
    return EntraState(draft, tested, active, pin, activation)


def _serialize(state: EntraState) -> bytes:
    def registration(value: EntraRegistration | None) -> dict[str, object] | None:
        if value is None:
            return None
        return {
            "revision": str(value.revision),
            "tenant_id": str(value.tenant_id),
            "client_id": str(value.client_id),
            "client_secret": value.client_secret,
        }

    return json.dumps(
        {
            "format": 1,
            "draft": registration(state.draft),
            "active": registration(state.active),
            "tested_revision": str(state.tested_revision) if state.tested_revision else None,
            "pinned_tenant_id": str(state.pinned_tenant_id) if state.pinned_tenant_id else None,
            "activation_id": str(state.activation_id) if state.activation_id else None,
        },
        separators=(",", ":"),
    ).encode("ascii")


def _require_private_file(descriptor: int) -> None:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
    ):
        raise EntraSettingsError("ENTRA_SETTINGS_UNAVAILABLE")


@dataclass(frozen=True)
class EntraStore:
    directory: Path | None
    installation_managed: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str], *, installation_managed: bool = False) -> EntraStore:
        value = env.get(ENV_PATH)
        return cls(Path(value) if value else None, installation_managed)

    def _checked_dir(self) -> Path:
        if self.installation_managed:
            raise EntraSettingsError("ENTRA_DEPLOYMENT_MANAGED")
        if self.directory is None:
            raise EntraSettingsError("ENTRA_SETTINGS_UNAVAILABLE")
        try:
            if not self.directory.is_absolute():
                raise OSError
            info = self.directory.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise OSError
        except OSError:
            raise EntraSettingsError("ENTRA_SETTINGS_UNAVAILABLE") from None
        return self.directory

    def read(self) -> EntraState:
        if self.installation_managed or self.directory is None:
            return EntraState()
        path = self._checked_dir() / FILENAME
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as stream:
                _require_private_file(stream.fileno())
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError
            return _deserialize(json.loads(raw))
        except FileNotFoundError:
            return EntraState()
        except (OSError, ValueError, RecursionError):
            raise EntraSettingsError("ENTRA_SETTINGS_UNAVAILABLE") from None

    def status(self) -> dict[str, object]:
        try:
            state = self.read()
        except EntraSettingsError:
            return {"source": "unavailable", "can_manage": False, "draft": None, "active": None}
        source = "deployment" if self.installation_managed else "gui" if self.directory else "unavailable"
        return {
            "source": source,
            "can_manage": source == "gui",
            "draft": (
                {**state.draft.public(), "tested": state.tested_revision == state.draft.revision}
                if state.draft
                else None
            ),
            "active": state.active.public() if state.active else None,
        }

    @contextmanager
    def _locked(self, directory: Path) -> Iterator[None]:
        descriptor = os.open(
            directory / LOCKNAME,
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        try:
            _require_private_file(descriptor)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def _write(self, directory: Path, state: EntraState) -> None:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=directory, mode="wb", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(_serialize(state))
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(directory / FILENAME)
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @contextmanager
    def active_login(self, activation: UUID) -> Iterator[None]:
        """Serialize final login binding against registration changes."""
        with self._locked(self._checked_dir()):
            if self.read().activation_id != activation:
                raise EntraSettingsError("ENTRA_ACTIVE_CHANGED")
            yield

    def _change(self, change: Callable[[EntraState], EntraState],
                invalidate: Callable[[], None] | None = None) -> EntraState:
        directory = self._checked_dir()
        try:
            with self._locked(directory):
                previous = self.read()
                result = change(previous)
                if result != previous:
                    if previous.activation_id != result.activation_id and invalidate is not None:
                        invalidate()
                    self._write(directory, result)
                return result
        except OSError:
            raise EntraSettingsError("ENTRA_SETTINGS_UNAVAILABLE") from None

    def save_draft(
        self,
        *,
        tenant_id: UUID | str,
        client_id: UUID | str,
        client_secret: str | None = None,
        expected_revision: UUID | None,
    ) -> EntraState:
        tenant, client = _uuid(tenant_id), _uuid(client_id)

        def change(state: EntraState) -> EntraState:
            if (state.draft.revision if state.draft else None) != expected_revision:
                raise EntraSettingsError("ENTRA_DRAFT_CHANGED")
            if state.pinned_tenant_id is not None and state.pinned_tenant_id != tenant:
                raise EntraSettingsError("ENTRA_TENANT_LOCKED")
            secret = client_secret
            if secret is None or secret == "":
                for value in (state.draft, state.active):
                    if value and (value.tenant_id, value.client_id) == (tenant, client):
                        secret = value.client_secret
                        break
            if secret is None or secret == "":
                raise EntraSettingsError("ENTRA_SECRET_REQUIRED")
            draft = EntraRegistration(uuid4(), tenant, client, _secret(secret))
            return replace(state, draft=draft, tested_revision=None)

        return self._change(change)

    def mark_tested(self, revision: UUID) -> EntraState:
        def change(state: EntraState) -> EntraState:
            if state.draft is None or state.draft.revision != revision:
                raise EntraSettingsError("ENTRA_DRAFT_CHANGED")
            return replace(state, tested_revision=revision)

        return self._change(change)

    def enable(self, revision: UUID, *, invalidate: Callable[[], None] | None = None) -> EntraState:
        def change(state: EntraState) -> EntraState:
            if state.draft is None or state.draft.revision != revision:
                raise EntraSettingsError("ENTRA_DRAFT_CHANGED")
            if state.tested_revision != revision:
                raise EntraSettingsError("ENTRA_TEST_REQUIRED")
            if state.active == state.draft:
                return state
            return replace(
                state, active=state.draft, pinned_tenant_id=state.draft.tenant_id, activation_id=uuid4()
            )

        return self._change(change, invalidate)

    def disable(self, revision: UUID, *, invalidate: Callable[[], None] | None = None) -> EntraState:
        def change(state: EntraState) -> EntraState:
            if state.active is None or state.active.revision != revision:
                raise EntraSettingsError("ENTRA_ACTIVE_CHANGED")
            # Invalidate any outstanding callback to a tested or prior draft,
            # including one that happens to refer to the current active secret.
            draft = replace(state.draft, revision=uuid4()) if state.draft else None
            return replace(state, active=None, draft=draft, tested_revision=None, activation_id=None)

        return self._change(change, invalidate)
