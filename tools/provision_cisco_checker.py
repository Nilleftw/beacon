"""Fedora: prompt on the controlling terminal and store only user-bound ciphertext."""

import getpass
import json
import os
import resource
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path


def main() -> None:
    if not sys.stdin.isatty() or not sys.stderr.isatty() or os.getuid() == 0:
        raise SystemExit("Run interactively as the Beacon service user.")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    warnings.simplefilter("error", getpass.GetPassWarning)
    os.umask(0o077)
    directory = Path.home() / ".config/beacon-checker"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
        raise SystemExit("Private credential directory required.")
    values = [getpass.getpass(label) for label in ("Cisco client ID: ", "Cisco client secret: ")]
    if not all(0 < len(v) <= 4096 and v.isascii() and v.isprintable() and not v.isspace() for v in values):
        raise SystemExit("Invalid input.")
    sealed = subprocess.run(
        ["/usr/bin/systemd-creds", "encrypt", "--user", "--name=beacon-cisco", "-", "-"],
        input=json.dumps(values).encode(),
        capture_output=True,
        timeout=30,
    )
    if sealed.returncode or not sealed.stdout:
        raise SystemExit("Encryption failed. Nothing stored.")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
        out.write(sealed.stdout)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, directory / "beacon-cisco.cred")
    print("Encrypted Cisco credential saved for this Fedora user.")


if __name__ == "__main__":
    main()
