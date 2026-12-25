"""Prompt for a local operator password and print only its scrypt hash."""

from __future__ import annotations

import argparse
import getpass

from fortiwatch.local_auth import hash_password
from fortiwatch.password_policy import PasswordPolicyError, validate_new_password


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--username", default="operator", help="Local account name for predictable-password screening",
    )
    args = parser.parse_args()
    first = getpass.getpass("Local operator password (16+ characters): ")
    second = getpass.getpass("Confirm password: ")
    if first != second:
        raise SystemExit("Passwords differ")
    try:
        validate_new_password(first, username=args.username)
    except PasswordPolicyError as exc:
        raise SystemExit(str(exc)) from None
    print(hash_password(first))


if __name__ == "__main__":
    main()
