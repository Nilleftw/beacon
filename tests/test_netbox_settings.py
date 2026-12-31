"""Integration credential handling and host archive secret exclusion."""
import subprocess
import tarfile
from dataclasses import replace
from uuid import uuid4

import pytest

from beacon import netbox_settings as store
from tools.backup_installation import Compose

KEY = "synthetic-session-key-at-least-32-characters"
READ = "nbt_test.synthetic-read-credential"
WRITE = "a" * 40


def test_installation_bound_credentials_and_recovery(tmp_path):
    directory = tmp_path / "secret"
    directory.mkdir(mode=0o700)
    env = {
        store.ENV_DIRECTORY: str(directory),
        store.ENV_ORIGIN: "https://netbox.example.test",
    }
    host = store.deployment(env)
    assert host
    config = store.Configuration(uuid4(), host.origin, 1, "firmware", True, "4.7.8", True, True)
    credentials = store.Credentials(READ, WRITE)
    store.write_credentials(host, config, credentials, KEY)
    assert store.read_credentials(host, config, KEY) == credentials
    assert store.read_credentials(host, config, "another-synthetic-key-at-least-32-chars") is None
    status = store.public_status(host, config, KEY)
    assert status["enabled"] and status["writeback_enabled"]
    for entry in directory.iterdir():
        assert entry.stat().st_mode & 0o077 == 0
        assert READ.encode() not in entry.read_bytes() and WRITE.encode() not in entry.read_bytes()
    with store.exclusive(host), pytest.raises(store.SettingsError):
        with store.exclusive(host):
            pass
    next_config = replace(config, generation=2)
    store.write_credentials(host, next_config, credentials, KEY)
    store.discard_previous(host, next_config)
    assert store.read_credentials(host, config, KEY) is None
    assert store.read_credentials(host, next_config, KEY) == credentials
    # Recovery metadata retained but credential volume contents excluded.
    assert not store.public_status(host, config, KEY)["enabled"]
    assert store.deployment({**env, "BEACON_NETBOX_AVAILABLE": "0"}) is None


def test_host_volume_tar_excludes_all_secret_contents(tmp_path):
    volume = tmp_path / "volume"
    volume.mkdir(mode=0o700)
    (volume / "ciphertext.json").write_text("synthetic ciphertext")
    (volume / "temp").mkdir()
    (volume / "temp" / "abandoned").write_text("synthetic stray file")
    compose = object.__new__(Compose)
    compose.volumes = {"netbox_secrets": "synthetic_netbox_secrets"}
    compose.attached = lambda _: False

    def fake_docker(*args, stdout=None, **_kwargs):
        assert "--no-recursion" in args
        subprocess.run(["tar", "--create", "--file=-", f"--directory={volume}",
                        "--numeric-owner", "--no-recursion", "."], stdout=stdout, check=True)

    compose.docker = fake_docker
    archive = tmp_path / "volume.tar"
    compose.volume_tar("synthetic_netbox_secrets", "synthetic-image", archive)
    with tarfile.open(archive) as tar:
        assert tar.getnames() == ["."]
        assert tar.getmembers()[0].mode == 0o700
