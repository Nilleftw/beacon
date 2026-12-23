"""The synthetic worker must never start in production mode."""

import pytest

from tools.run_dev_worker import main


@pytest.mark.parametrize("environment,enabled", [
    ("production", "1"), ("development", "0"), ("", "1"),
])
def test_worker_rejects_non_development_auth(monkeypatch, environment, enabled):
    monkeypatch.setenv("FORTIWATCH_ENV", environment)
    monkeypatch.setenv("FORTIWATCH_DEV_AUTH", enabled)
    with pytest.raises(RuntimeError, match="development-only"):
        main()
