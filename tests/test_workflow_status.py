"""Current decision classification never changes vendor applicability."""

from datetime import UTC, datetime, timedelta

import pytest

from fortiwatch.workflow_status import current_workflow_state, decision_bucket

NOW = datetime(2026, 11, 28, tzinfo=UTC)


@pytest.mark.parametrize(("event", "stale", "expected"), [
    (None, False, "NEW"),
    (None, True, "RECHECK_PENDING"),
    ({"state": "INVESTIGATING", "revision_sha256": "revision",
      "asset_fingerprint": "asset", "expires_at": None}, False, "INVESTIGATING"),
    ({"state": "ACCEPTED_RISK", "revision_sha256": "revision",
      "asset_fingerprint": "asset", "expires_at": NOW + timedelta(days=1)}, False,
     "ACCEPTED_RISK"),
    ({"state": "RESOLVED", "revision_sha256": "old",
      "asset_fingerprint": "asset", "expires_at": None}, False, "NEEDS_REVIEW"),
    ({"state": "NOT_APPLICABLE", "revision_sha256": "revision",
      "asset_fingerprint": "old", "expires_at": None}, False, "NEEDS_REVIEW"),
    ({"state": "ACCEPTED_RISK", "revision_sha256": "revision",
      "asset_fingerprint": "asset", "expires_at": NOW}, False, "NEEDS_REVIEW"),
    ({"state": "RESOLVED", "revision_sha256": "revision",
      "asset_fingerprint": "asset", "expires_at": None}, True, "RECHECK_PENDING"),
])
def test_current_workflow_state(event, stale, expected):
    assert current_workflow_state(event, "revision", "asset", stale, NOW) == expected


@pytest.mark.parametrize(("match_state", "stale", "state", "expected"), [
    ("AFFECTED", False, "NEW", "OPEN"),
    ("AFFECTED", False, "PLANNED", "OPEN"),
    ("AFFECTED", False, "NEEDS_REVIEW", "OPEN"),
    ("AFFECTED", False, "RESOLVED", "COMPLETE"),
    ("AFFECTED", False, "ACCEPTED_RISK", "COMPLETE"),
    ("AFFECTED", True, "RESOLVED", None),
    ("UNKNOWN", False, "NEW", None),
    ("NOT_AFFECTED", False, "NEW", None),
])
def test_decision_bucket(match_state, stale, state, expected):
    assert decision_bucket(match_state, stale, state) == expected
