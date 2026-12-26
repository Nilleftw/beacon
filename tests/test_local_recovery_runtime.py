"""Private runtime gating does not fetch relay secrets, mail, or connect unnecessarily."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from tools import local_recovery_service as runtime


def test_disabled_worker_does_not_read_configure_or_connect(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["local_recovery_service", "worker"])
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED", "0")
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_ENABLED", "1")
    monkeypatch.setattr(runtime.SMTPSettings, "from_env", Mock(side_effect=AssertionError))
    monkeypatch.setattr(runtime, "_read_credential", Mock(side_effect=AssertionError))
    monkeypatch.setattr(runtime, "create_engine", Mock(side_effect=AssertionError))
    assert runtime.main() == 0
    assert capsys.readouterr().out == '{"local_recovery_mail": "disabled"}\n'


def test_cleanup_status_uses_only_cleanup_role_with_mail_disabled(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["local_recovery_service", "cleanup-status"])
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED", "0")
    monkeypatch.setenv("BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD", "synthetic-only")
    monkeypatch.setattr(runtime.SMTPSettings, "from_env", Mock(side_effect=AssertionError))
    credential = Mock(return_value="synthetic-only")
    monkeypatch.setattr(runtime, "_read_credential", credential)
    from unittest.mock import MagicMock

    engine = MagicMock()
    conn = engine.connect.return_value.__enter__.return_value
    conn.scalar.side_effect = lambda _, params: params["signature"] in runtime.CLEANUP_FUNCS
    builder = Mock(return_value=engine)
    monkeypatch.setattr(runtime, "create_engine", builder)
    assert runtime.main() == 0
    credential.assert_called_once_with("BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD")
    assert "/beacon" in builder.call_args.args[0]
    assert runtime.RECOVERY_CLEANUP in builder.call_args.args[0]
    assert capsys.readouterr().out == '{"local_recovery_cleanup": "ready"}\n'


@pytest.mark.parametrize("configured", [True, False])
def test_unready_worker_returns_redacted_status(monkeypatch, capsys, configured):
    monkeypatch.setattr("sys.argv", ["local_recovery_service", "status"])
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED", "1")
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", "https://beacon.example.test")
    monkeypatch.setattr(runtime, "CONFIG", Path("/not-present"))
    monkeypatch.setattr(runtime.SMTPSettings, "from_env", Mock(return_value=object() if configured else None))
    monkeypatch.setattr(runtime, "_read_credential", Mock(side_effect=ValueError("not a public error")))
    monkeypatch.setattr(runtime, "create_engine", Mock(side_effect=AssertionError))
    assert runtime.main() == 1
    assert capsys.readouterr().out == '{"local_recovery_mail": "unavailable"}\n'


def test_setup_cannot_provision_mail_without_cleanup(monkeypatch):
    from tools.compose_service import provision_recovery_roles

    monkeypatch.setenv("BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD", "a" * 32)
    monkeypatch.delenv("BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD", raising=False)
    connection = Mock()
    with pytest.raises(ValueError, match="both recovery delivery and cleanup"):
        provision_recovery_roles(connection, set())
    connection.execute.assert_not_called()


def test_auto_worker_waits_for_gui_then_stops_when_disabled(monkeypatch, tmp_path):
    from unittest.mock import MagicMock

    from beacon.smtp_settings import _write

    monkeypatch.setattr("sys.argv", ["local_recovery_service", "worker"])
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED", "auto")
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", "https://beacon.example.test")
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_SETTINGS_DIR", str(tmp_path))
    monkeypatch.setenv("BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD", "a" * 32)
    monkeypatch.setattr(runtime, "CONFIG", tmp_path / "not-present")
    monkeypatch.setattr(runtime.SMTPSettings, "from_env", Mock(side_effect=AssertionError))
    monkeypatch.setattr(runtime, "_read_credential", Mock(return_value="a" * 32))
    engine = MagicMock()
    conn = engine.connect.return_value.__enter__.return_value
    conn.scalar.side_effect = lambda _, params: params["signature"] in runtime.MAIL_FUNCS
    monkeypatch.setattr(runtime, "create_engine", Mock(return_value=engine))
    delivered = []
    for name in ("deliver_managed_enrollment_one", "deliver_managed_reset_one",
                 "deliver_bootstrap_enrollment_one", "deliver_bootstrap_reset_one",
                 "deliver_account_security_notice_one", "deliver_invitation_one"):
        monkeypatch.setattr(runtime, name, lambda *args, **kw: delivered.append(kw["settings"]))
    configuration = {"enabled": True, "host": "smtp.example.test", "port": 587,
                     "tls": "starttls", "sender": "beacon@example.test", "username": "", "password": ""}
    waits = 0

    def sleep(_):
        nonlocal waits
        waits += 1
        if waits == 1:
            assert not delivered
            _write(tmp_path / "settings.json", configuration)
        elif waits == 2:
            assert len(delivered) == 6
            assert all(item.host == "smtp.example.test" for item in delivered)
            _write(tmp_path / "settings.json", {**configuration, "enabled": False})
        else:
            assert len(delivered) == 6
            raise KeyboardInterrupt

    monkeypatch.setattr(runtime.time, "sleep", sleep)
    with pytest.raises(KeyboardInterrupt):
        runtime.main()
