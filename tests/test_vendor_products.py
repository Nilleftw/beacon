"""Product policy is independent of applicability, and explicit catalog preferences survive."""
import json
from unittest.mock import Mock

import pytest

from beacon.fortios_sync import configure
from beacon.vendor_products import ProductPolicy, declared_cisco_scope, validate, with_explicit_mentions
from tools.run_fortios_catalog import poll
from tools.vendor_catalog_worker import retain_excluded_catalog


def test_policy_or_and_unknown_scope_retained():
    p = ProductPolicy(frozenset({"asa"}), 3)
    assert p.includes("cisco", ["asa", "ftd"])
    assert not p.includes("cisco", ["ios_xe"])
    assert p.includes("cisco", ["ios_xe"], complete=False)
    assert p.includes("cisco", ["unknown future product"])
    assert ProductPolicy(None).includes("cisco", ["ios_xe"])
    assert not p.catalog_includes("cisco", "ftd")
    assert validate("cisco", ["ftd", "asa"]) == ["asa", "ftd"]
    with pytest.raises(ValueError):
        validate("cisco", ["unknown"])
    with pytest.raises(ValueError):
        validate("cisco", [])
    assert with_explicit_mentions("cisco", {"ios_xe"}, b"Cisco IOS XE Software") == {"ios_xe"}
    assert declared_cisco_scope(b'{"product_tree":{"branches":[]}}') is None


def test_catalog_activation_respects_explicit_opt_out(tmp_path):
    refresh = Mock()

    def stop(_seconds):
        raise StopIteration

    with pytest.raises(StopIteration):
        poll(tmp_path, refresh, sleep=stop, clock=lambda: 100, enabled_by_default=False,
             product_generation=lambda: 1)
    assert refresh.call_count == 1
    assert json.loads((tmp_path / "state.json").read_text())["enabled"] is True
    configure(tmp_path, False, 101)
    with pytest.raises(StopIteration):
        poll(tmp_path, refresh, sleep=stop, clock=lambda: 1000, enabled_by_default=False,
             product_generation=lambda: 2)
    assert refresh.call_count == 1
    assert json.loads((tmp_path / "state.json").read_text())["enabled"] is False


def test_catalog_retains_excluded_verified_rows():
    old = {"models": [{"product": "Junos OS Evolved", "name": "PTX"}],
           "releases": [{"product": "Junos OS Evolved", "version": "1"}]}
    fresh = {"models": [{"product": "Junos OS", "name": "MX"},
                        {"product": "Junos OS Evolved", "name": "new PTX"}],
             "releases": [{"product": "Junos OS", "version": "2"},
                          {"product": "Junos OS Evolved", "version": "new"}]}
    merged = retain_excluded_catalog("juniper", fresh, old, ProductPolicy(frozenset({"junos os"}), 1))
    assert [r["name"] for r in merged["models"]] == ["MX", "PTX"]
    assert [r["version"] for r in merged["releases"]] == ["2", "1"]

def test_outside_history_tracked_cisco_changes_still_eligible():
    from beacon.cisco_scan_plan import plan_recent_history

    paths, _, pending = plan_recent_history(
        {"2023/known.json": "2026-12-28T10:00:00Z", "2023/new.json": "2026-12-28T10:00:00Z"},
        {"2023/known.json": "2026-12-27T10:00:00Z"}, {}, 10, cutoff_year=2026,
        tracked=frozenset({"2023/known.json"}),
    )
    assert paths == ["2023/known.json"] and pending == 1
