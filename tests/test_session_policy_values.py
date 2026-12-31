"""Pure validation and audit label contracts."""
from uuid import uuid4

import pytest

from beacon.session_policy import audit_id, audit_label, effective, valid_policy


@pytest.mark.parametrize("idle,maximum", [(5, 15), (30, 480), (60, 1440), (60, 60)])
def test_policy_bounds_and_label(idle, maximum):
    assert valid_policy({"idle_minutes": idle, "maximum_minutes": maximum})
    assert audit_label(audit_id(idle, maximum)) == f"Idle {idle} min; maximum {maximum} min"
    assert effective(idle, maximum, None).effective_maximum_minutes == maximum


@pytest.mark.parametrize("values", [
    {"idle_minutes": 0, "maximum_minutes": 15},
    {"idle_minutes": 4, "maximum_minutes": 15},
    {"idle_minutes": 61, "maximum_minutes": 480},
    {"idle_minutes": 30, "maximum_minutes": 14},
    {"idle_minutes": 30, "maximum_minutes": 1441},
    {"idle_minutes": 31, "maximum_minutes": 30},
    {"idle_minutes": True, "maximum_minutes": 480},
    {"idle_minutes": 30.0, "maximum_minutes": 480},
    {"idle_minutes": "30", "maximum_minutes": 480},
    {"idle_minutes": 30, "maximum_minutes": 480, "extra": 0},
    {"idle_minutes": 30}, [],
])
def test_bad_policy_rejected(values):
    assert not valid_policy(values)


def test_deployment_cap_clips_both_without_overwriting_saved_values():
    assert effective(60, 1440, 15).payload() == {
        "idle_minutes": 60, "maximum_minutes": 1440,
        "effective_idle_minutes": 15, "effective_maximum_minutes": 15,
        "deployment_maximum_minutes": 15,
    }
    assert audit_label(uuid4()) is None
    with pytest.raises(ValueError):
        effective(30, 480, 481)
