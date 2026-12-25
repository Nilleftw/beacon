"""Offline screening security and deployment behavior using synthetic candidates only."""

import subprocess
import sys

import pytest

from fortiwatch import password_policy
from fortiwatch.local_auth import hash_password, verify_password
from fortiwatch.password_policy import PasswordPolicyError, blocklist, origin_context, validate_new_password


def test_ranked_list_has_policy_length_coverage_and_exact_membership():
    assert len(blocklist()) == 6588
    for candidate in ("1234567890123456", "qwertyuiopasdfghjkl", "QWERTYUIOPASDFGHJKL"):
        with pytest.raises(PasswordPolicyError) as error:
            validate_new_password(candidate)
        assert error.value.code == "PASSWORD_BLOCKED"
    # Screen whole values, not substrings and not arbitrary composition.
    for candidate in (
        "qwertyuiopasdfghjkl is not my whole passphrase",
        "golden meadows extend northward",
        "éclair sæter øresund 漢字 🎄",
        "!@#$%^&*()_+-={}[]",
        "unusually-long-synthetic-" * 30,
    ):
        validate_new_password(candidate)


def test_context_predictable_full_variants_but_not_substrings():
    context = origin_context("https://exampletenant.local.test:19444")
    for candidate in (
        "BeaconPassword2026", "FortiWatch!!20261223", "OperatorOperatorOperator",
        "Synthetic-Username2026", "exampletenant202612",
    ):
        with pytest.raises(PasswordPolicyError) as error:
            validate_new_password(candidate, username="synthetic.username", context=context)
        assert error.value.code == "PASSWORD_BLOCKED"
    validate_new_password("Beacon's northern lights glimmer", username="synthetic.username", context=context)


def test_policy_does_not_change_storage_or_existing_sign_in():
    legacy = "1234567890123456"
    assert verify_password(legacy, hash_password(legacy))
    original = "Case-Sensitive ångström 1234"
    assert verify_password(original, hash_password(original))
    assert not verify_password(original.casefold(), hash_password(original))
    for value in (" " * 16, "short", "x" * 1025, "invalid unicode\ud800 password"):
        with pytest.raises(PasswordPolicyError) as error:
            validate_new_password(value)
        assert error.value.code == "PASSWORD_INVALID"


def test_corrupt_or_missing_list_fails_closed_without_affecting_verification(monkeypatch, tmp_path):
    old = "synthetic-old-security-passphrase"
    encoded = hash_password(old)
    monkeypatch.setattr(password_policy, "_BLOCKLIST_PATH", tmp_path / "list.json")
    try:
        for missing in (True, False):
            if not missing:
                (tmp_path / "list.json").write_text("[]")
            blocklist.cache_clear()
            with pytest.raises(PasswordPolicyError) as error:
                validate_new_password("synthetic-novel-security-passphrase")
            assert error.value.code == "PASSWORD_POLICY_UNAVAILABLE"
            assert verify_password(old, encoded)
    finally:
        blocklist.cache_clear()


def test_explicit_install_password_rejected_before_credentials_generated():
    cmd = [sys.executable, "-m", "tools.compose_service", "configure"]
    weak = subprocess.run(cmd, input="1234567890123456\n", text=True, capture_output=True)
    assert weak.returncode != 0 and not weak.stdout and "PASSWORD_BLOCKED" in weak.stderr
    assert "1234567890123456" not in weak.stderr
    valid = subprocess.run(cmd, input="synthetic-novel-install-password\n", text=True, capture_output=True)
    assert valid.returncode == 0 and "FW_OPERATOR_HASH=" in valid.stdout
    assert "synthetic-novel-install-password" not in valid.stdout + valid.stderr
