import json
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

from fortiwatch.action_notices import NoticeSignal, group_notices
from fortiwatch.advisory_routine import routine_csaf_revision


def test_notice_group_never_crosses_team_customer_or_unlabelled_assets():
    now = datetime.now(UTC)
    first = NoticeSignal(now, "fortinet", "FG-IR-26-1234", "revision", "NEW_AFFECTED", "East", "A",
                         uuid4(), "one.example", uuid4(), "Site 1", True)
    second = replace(first, asset=uuid4(), hostname="two.example", site=uuid4())
    other_team = replace(first, asset=uuid4(), team="West")
    other_customer = replace(first, asset=uuid4(), customer="B")
    unlabelled = replace(first, asset=uuid4(), customer=None)
    another_unlabelled = replace(unlabelled, asset=uuid4())
    low_priority = replace(first, asset=uuid4(), high_priority=False)
    groups = group_notices(
        [first, first, second, other_team, other_customer, unlabelled, another_unlabelled, low_priority],
        set(),
    )
    assert len(groups) == 5
    together, = [group for group in groups if group["team"] == "East" and group["customer"] == "A"]
    assert together["asset_count"] == 2 and together["site_count"] == 2


def test_only_advisory_tracking_changes_are_routine():
    def doc(version="1", score=3):
        return json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": "test", "version": version}},
            "vulnerabilities": [{"scores": [score]}], "product_tree": {},
        }).encode()

    assert routine_csaf_revision(doc(), doc("2"))
    assert not routine_csaf_revision(doc(), doc("2", score=8))
    assert not routine_csaf_revision(doc(), b"broken")
