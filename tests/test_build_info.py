import pytest

from fortiwatch import build_info


@pytest.mark.parametrize(("payload", "expected"), [
    (b"a" * 40 + b"\n", "a" * 40),
    (b"a" * 39, None),
    (b"secret output", None),
    (b"a" * 100, None),
    (None, None),
])
def test_running_revision(monkeypatch, tmp_path, payload, expected):
    path = tmp_path / "_build_revision"
    monkeypatch.setattr(build_info, "BUILD_REVISION", path)
    if payload is not None:
        path.write_bytes(payload)
    assert build_info.running_revision() == expected
