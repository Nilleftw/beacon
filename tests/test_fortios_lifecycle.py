from datetime import UTC, datetime, timedelta

from fortiwatch.fortios_lifecycle import fortios_lifecycle


def test_fortigate_verified_compatibility_is_not_a_ceiling_and_does_not_infer_hardware_support():
    for model in ('FortiGate 200E','FortiGate 401F','FortiGate 40F','FortiGate 50G','FortiGate 60F',
                  'FortiGate 70G','FortiGate 90G','FortiGate 91G','FG-60F'):
        details = fortios_lifecycle('fortinet', 'FortiGate', model)
        assert details and details['verified_release'] == '8.0.1'
        assert 'last_train' not in details
    assert fortios_lifecycle('fortinet','fortios','FortiGate 60F')['end_of_support']=='2032-01-13'
    assert fortios_lifecycle('fortinet','fortios','FortiGate 30D')['end_of_support']=='2021-11-30'
    for model in ('FortiGate 60F-POE', '60F'):
        assert fortios_lifecycle('fortinet', 'FortiGate', model) == {'state':'unverified'}
    assert fortios_lifecycle('fortinet', 'FortiGate', 'FortiGate Virtual Domain')['state']=='not_applicable'
    assert 'verified_release' not in fortios_lifecycle('fortinet', 'FortiAnalyzer', 'FortiGate 60F')
    assert fortios_lifecycle('cisco', 'Cisco ASA', 'FortiGate 60F') is None


def test_settle_delay_and_firmware_branch_are_distinct_from_hardware_dates():
    now = datetime(2026, 12, 17, tzinfo=UTC)
    after = now + timedelta(minutes=15)
    assert (
        fortios_lifecycle("fortinet", "fortios", "FortiGate 60F", after, now=now)["state"]
        == "pending"
    )
    assert (
        fortios_lifecycle("fortinet", "fortios", "FortiGate 60F", after, now=after)[
            "verified_release"
        ]
        == "8.0.1"
    )
    for version, date in (("7.4.13", "2028-11-11"), ("v7.6.8", "2030-01-25")):
        details = fortios_lifecycle("fortinet", "FortiGate", "FortiGate 60F", installed=version)
        assert (
            details["firmware_end_of_support"] == date and details["end_of_support"] == "2032-01-13"
        )
    for unsupported in ("unknown", "7.6.8-special"):
        assert "firmware_end_of_support" not in fortios_lifecycle(
            "fortinet", "fortios", "FGTVM", installed=unsupported
        )


def test_parser_never_uses_order_date_nr_manufactured_support():
    import pytest

    from fortiwatch.fortios_lifecycle import parse_lifecycle
    feed = (
        b"<rss><channel>"
        b"<item><title>FortiGate-30D</title><description>Category: FortiGate, "
        b"End of Support: 2021-11-30, Last Supported Software Version: N/A</description></item>"
        b"<item><title>FortiGate-30D-POE</title><description>Category: FortiGate, "
        b"End of Support: 2022-01-01, Last Supported Software Version: 6.0.0</description></item>"
        b"<item><title>FortiGate-40F</title><description>Category: FortiGate, "
        b"End of Order: 2027-01-01</description></item></channel></rss>"
    )
    records=parse_lifecycle(feed,hardware=True)
    assert records == {'30D':{'end_of_support':'2021-11-30'},
                       '30D-POE':{'end_of_support':'2022-01-01','last_release':'6.0.0'}}
    with pytest.raises(ValueError):
        parse_lifecycle(b'<!DOCTYPE rss><rss/>',hardware=True)

def test_remaining_inventory_families_require_model_or_sku_not_a_guess():
    assert (
        fortios_lifecycle("fortinet", "FortiAP", "FortiAP 231F")["end_of_support"] == "2029-10-24"
    )
    assert (
        fortios_lifecycle("fortinet", "FortiSwitch", "FortiSwitch 248E-FPOE")["verified_release"]
        == "7.6.5"
    )
    for family, model in (
        ("FortiGate", "FGTVM"),
        ("FortiAnalyzer", "FortiAnalyzer-VM64"),
        ("FortiManager", "FortiManager-VM64"),
    ):
        row = fortios_lifecycle("fortinet", family, model)
        assert row["state"] == "sku_needed" and "end_of_support" not in row
    assert "end_of_support" not in fortios_lifecycle("fortinet", "FortiSwitch", "FortiAP 231F")


def test_lan_installed_branch_evidence_is_separate_from_model_scope(monkeypatch):
    monkeypatch.setattr("fortiwatch.fortios_lifecycle.reference", lambda: {
        "hardware": {}, "software": {"FortiSwitchOS": {"7.4": "2029-01-01"},
                                      "FortiAP": {"7.4": "2028-01-01"}},
    })
    for family in ("FortiSwitch", "FortiSwitchOS"):
        row = fortios_lifecycle("fortinet", family, "FS-999F", installed="v7.4.99-build0007")
        assert row["firmware_end_of_support"] == "2029-01-01"
        assert "end_of_support" not in row
    assert fortios_lifecycle("fortinet", "FortiAP", "FAP-999F", installed="7.4.99.0007")[
        "firmware_end_of_support"] == "2028-01-01"
    assert "firmware_end_of_support" not in fortios_lifecycle(
        "fortinet", "FortiAP-W2", "FAP-999F", installed="7.4.99.0007")
