from datetime import UTC, datetime, timedelta

from fortiwatch.cisco_lifecycle import above_last_train, lifecycle_for_model, parse_final_asa_trains


def test_cisco_lifecycle_known_eol_delays_new_catalogue_models_and_does_not_guess():
    now = datetime(2026, 12, 17, tzinfo=UTC)
    pending = lifecycle_for_model("cisco", "Cisco ASA", "ASA 5505", now + timedelta(minutes=15), now=now)
    assert pending == {"state": "pending", "lookup_after": "2026-12-17T00:15:00+00:00"}
    row = lifecycle_for_model("cisco", "Cisco ASA", "ASA5505-BUN-K9", now - timedelta(seconds=1), now=now)
    assert row and row["state"] == "end_of_support" and row["end_of_support"] == "2022-08-31"
    assert row["last_train"] == "9.2"
    assert above_last_train("9.20.4.49", row) and not above_last_train("9.2(4)33", row)
    patched = lifecycle_for_model("cisco", "Cisco ASA", "ASA 5506-X", now=now)
    assert patched and not above_last_train("9.16.4.103", patched)
    assert lifecycle_for_model("fortinet", "FortiGate", "FortiGate 60F", now=now) is None
    assert lifecycle_for_model("cisco", "Cisco ASA", "ASA 5506", now=now, extra={}) == {"state": "unverified"}
    assert lifecycle_for_model("cisco", "Cisco ASA", "FPR4110", now=now)["last_train"] == "9.18"
    assert lifecycle_for_model("cisco", "Cisco IOS XE", "ASR1001-X", now=now)["last_release"] == "17.9.8"


def test_public_cisco_guide_parser_requires_explicit_final_train_and_no_conflict():
    source = """
       <p>ASA 9.2 was the final version for the ASA 5505.</p>
       <p>ASA 9.24 is a recommended branch for ASA 5507.</p>
       <p>ASA 9.18 was the final version for the Firepower 4110, 4120, 4140, and 4150.</p>
       <p>ASA 9.20 was the final version for the ASA 5525-X.</p>
       <p>ASA 9.14 was the final version for the ASA 5525-X.</p>
       <script>ASA 9.19 was the final version for the ASA 5505.</script>
    """
    assert parse_final_asa_trains(source) == {
        "ASA5505": "9.2", "FPR4110": "9.18", "FPR4120": "9.18",
        "FPR4140": "9.18", "FPR4150": "9.18",
    }


def test_compatibility_is_not_an_end_of_support_or_a_firmware_ceiling():
    for family, model, release in (("Cisco ASA","ASAv10","9.24(10)"),("Cisco ASA","FPR1140","9.24(10)"),
                                  ("Cisco IOS XE","C9200L-24T-4G","26.1.x")):
        row=lifecycle_for_model("cisco",family,model,extra={})
        assert row['verified_release']==release and 'last_train' not in row and 'end_of_support' not in row
