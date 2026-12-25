from dataclasses import replace
from uuid import uuid4

import pytest

from fortiwatch.entra_refresh_crypto import RefreshBinding, RefreshMaterial, open_refresh, seal_refresh


def test_refresh_ciphertext_is_bound_and_tamper_evident():
    key = "test-installation-session-key-with-adequate-length"
    binding = RefreshBinding("a" * 64, uuid4(), uuid4(), uuid4(), uuid4())
    material = RefreshMaterial("synthetic-confidential-refresh-token", "b" * 32, "synthetic-subject", 100, 89)
    encrypted = seal_refresh(key, binding, material)
    assert seal_refresh(key, binding, material) != encrypted
    assert material.token.encode() not in encrypted
    assert material.token not in repr(material)
    assert open_refresh(key, binding, encrypted) == material
    for name in ("session_hash", "directory", "application", "person", "activation"):
        changed = replace(binding, **{name: "c" * 64 if name == "session_hash" else uuid4()})
        with pytest.raises(ValueError):
            open_refresh(key, changed, encrypted)
    with pytest.raises(ValueError):
        open_refresh("different-installation-key-with-adequate-length", binding, encrypted)
    with pytest.raises(ValueError):
        open_refresh(key, binding, encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
