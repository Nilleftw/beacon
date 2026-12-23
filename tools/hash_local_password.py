"""Prompt for a local operator password and print only its scrypt hash."""

from __future__ import annotations

import getpass

from fortiwatch.local_auth import hash_password


def main() -> None:
    first = getpass.getpass("Local operator password (16+ characters): ")
    second = getpass.getpass("Confirm password: ")
    if first != second:
        raise SystemExit("Passwords differ")
    print(hash_password(first))


if __name__ == "__main__":
    main()
