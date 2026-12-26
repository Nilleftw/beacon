import pytest

from beacon import build_info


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


@pytest.mark.parametrize(("manifest", "expected"), [
    ('[project]\nname = "beacon"\nversion = "9.8.7"\n', "9.8.7"),
    ('[project]\nname = "beacon"\nversion = "0.1.3.dev0"\n', "0.1.3.dev0"),
    ('[project]\nname = "something-else"\nversion = "9.8.7"\n', None),
    ('[project]\nname = "beacon"\nversion = "sensitive configuration text"\n', None),
    ('[project]\nname = "beacon"\nversion = 1\n', None),
    ('[project]\nname = "beacon"\n[tool.example]\nversion = "1.2.3"\n', None),
    ('malformed TOML', None),
    (None, None),
])
def test_running_version_reads_actual_artifact_manifest(monkeypatch, tmp_path, manifest, expected):
    path = tmp_path / "pyproject.toml"
    monkeypatch.setattr(build_info, "PROJECT_MANIFEST", path)
    if manifest is not None:
        path.write_text(manifest, encoding="utf-8")
    assert build_info.running_version() == expected
