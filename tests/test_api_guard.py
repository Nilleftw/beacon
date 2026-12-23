"""P1 development API refuses production and implicit development auth."""

from uuid import uuid4

import pytest

from fortiwatch.api import ApiSettings, create_app


@pytest.mark.parametrize(
    ("environment", "enabled"),
    [("production", True), ("development", False), ("", True)],
)
def test_dev_auth_is_rejected_outside_explicit_development(environment, enabled):
    settings = ApiSettings(environment, enabled, "postgresql+psycopg://ignored", uuid4(), uuid4())
    with pytest.raises(RuntimeError, match="development-only"):
        create_app(settings)
