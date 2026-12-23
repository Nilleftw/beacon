"""Advisory display projections preserve explicit vendor evidence only."""

from fortiwatch.advisory_display import affected_ranges_by_vulnerability


def _rule(product_id: object, source_status: str = "known_affected") -> dict[str, object]:
    return {"product_id": product_id, "source_status": source_status}


def test_display_ranges_are_exact_scoped_and_conservative():
    entries = [
        {"rules": [_rule("FortiOS 7.4.10"), _rule("FortiOS 7.4.9"), _rule("FortiOS 7.4.9"),
                   _rule("FortiOS >=7.0.1|<=7.0.5"), _rule("FortiOS 7.0.8", "known_not_affected")]},
        {"rules": [_rule("FortiOS >=7.4.9|<=7.6.1"), _rule("FortiOS >=7.4.10|<=7.4.9"),
                   _rule("FortiOS >7.4.9"), _rule(None), _rule("FortiManager 7.2.1")]},
    ]
    assert affected_ranges_by_vulnerability(entries) == {
        "entries": {
            "0": {"FortiOS 7.4": ["7.4.9", "7.4.10"], "FortiOS 7.0": ["7.0.1 through 7.0.5"]},
            "1": {"FortiManager 7.2": ["7.2.1"]},
        },
        "incomplete": True,
    }


def test_display_ranges_bound_payload_and_mark_truncation():
    values = [_rule(f"FortiOS 7.4.{i}") for i in range(161)]
    result = affected_ranges_by_vulnerability([{"rules": values}])
    assert result == {
        "entries": {"0": {"FortiOS 7.4": [f"7.4.{i}" for i in range(160)]}},
        "incomplete": True,
    }


def test_display_explicit_whole_branch_without_implying_adjacent_branches():
    entries = [{"rules": [_rule("FortiOS 7.4 all versions")]}]
    assert affected_ranges_by_vulnerability(entries) == {
        "entries": {"0": {"FortiOS 7.4": ["7.4 (all versions)"]}},
        "incomplete": False,
    }
