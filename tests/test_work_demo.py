import hashlib
from pathlib import Path

import pytest

from fortiwatch.cisco_source import BASE_URL
from tools.work_demo import load_reviewed_cisco


def test_work_demo_reuses_only_verified_cached_evidence(tmp_path):
    raw = (Path(__file__).parent / "fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    name = "cisco-sa-synthetic-firewall.json"
    path = f"2026/{name}"
    digest = hashlib.sha256(raw).hexdigest()
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {name}".encode()
    payload = {BASE_URL + path: raw, BASE_URL + path + ".sha512": checksum}

    def offline(_url):
        pytest.fail("The work demo cache should have avoided the network")

    assert load_reviewed_cisco(tmp_path, path, digest, payload.__getitem__) == (raw, checksum)
    assert load_reviewed_cisco(tmp_path, path, digest, offline) == (raw, checksum)
    cached = tmp_path / "cisco" / path.removesuffix(".json") / f"{digest}.json"
    cached.write_bytes(raw + b"\n")
    with pytest.raises(ValueError, match="SHA-512 mismatch"):
        load_reviewed_cisco(tmp_path, path, digest, offline)
