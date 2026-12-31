import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from beacon.cisco_lifecycle import above_last_train, lifecycle_for_model
from beacon.meraki_lifecycle import FAMILIES, PRODUCTS, SOURCE, lookup, parse_lifecycle, refresh


def table(rows: list[tuple[str, str, str, str]]) -> str:
    return (
        "<table><tr><th>Product</th><th>Announcement</th><th>End-of-Sale Date</th>"
        "<th>End-of-Support Date</th></tr>"
        + "".join("<tr>" + "".join(f"<td>{value}</td>" for value in row) + "</tr>" for row in rows)
        + "</table>"
    )


DATE = ("Mar 30, 2026", "Dec 31, 2026", "Dec 31, 2031")
OLDER = ("Jan 27, 2021", "Apr 7, 2022", "Jul 21, 2026")


def fixture() -> bytes:
    rows = {
        "meraki_ms": [
            [("MS390-48UX2-HW", *DATE), ("MS210 Series", *DATE),
             ("MS390 4x10GE Module (MA-MOD-4x10)", *DATE)],
            [("MS220-8-HW, MS220-8P-HW", *OLDER)],
        ],
        "meraki_mr": [
            [("MR36, MR36H, MR44, MR46, MR46E and Accessories", *DATE)],
            [("MR33-HW", *OLDER)],
        ],
        "meraki_mx": [[("MX67C-HW-NA, MX67C-HW-WW, MX67C-NA, MX67C-WW", *DATE)],
                      [("MX84-HW", *OLDER)]],
        "meraki_z": [[("Z3C-HW-NA", "Mar 4, 2024", "Sep 4, 2024", "Sep 4, 2029"),
                      ("Z3C-HW-WW", "Aug 11, 2023", "Feb 11, 2024", "Feb 11, 2029")],
                     [("Z1-HW (US, UK, EU, AU)", *OLDER)]],
    }
    return "".join(f"<h3>{heading}</h3>" + "".join(table(t) for t in rows[family])
                   for heading, family in FAMILIES.items()).encode()


def test_explicit_hardware_identity_and_region_scope():
    result = parse_lifecycle(fixture())
    assert result["meraki_mr"]["MR36"]["support"] == "2031-12-31"
    assert result["meraki_mr"]["MR33-HW"] == result["meraki_mr"]["MR33"]
    assert result["meraki_ms"]["MS220-8P"]["support"] == "2026-07-21"
    assert "MS210" not in result["meraki_ms"]
    assert "MR33" not in result["meraki_mx"]
    assert "MX67C" not in result["meraki_mx"]
    assert result["meraki_z"]["Z3C-HW-NA"]["support"] == "2029-09-04"
    assert result["meraki_z"]["Z3C-HW-WW"]["support"] == "2029-02-11"
    assert "Z3C" not in result["meraki_z"]


def test_reject_partial_source_and_conflicting_rows():
    raw = fixture()
    with pytest.raises(ValueError):
        parse_lifecycle(raw.replace(b"End-of-Support Date", b"End-of-Sale Date", 1))
    with pytest.raises(ValueError):
        parse_lifecycle(raw.replace(b"Routers: MX", b"Unrecognized heading"))
    with pytest.raises(ValueError):
        parse_lifecycle(raw.replace(b"MR33-HW", b"MR36"))
    with pytest.raises(ValueError):
        parse_lifecycle(raw[:-20])


def test_atomic_cache_only_selected_and_model_projection(tmp_path: Path, monkeypatch):
    asa = tmp_path / "cisco-asa-lifecycle.json"
    monkeypatch.setenv("BEACON_RUNTIME_CISCO_LIFECYCLE_PATH", str(asa))
    path = tmp_path / "meraki-hardware-lifecycle.json"
    calls = []

    def fetch():
        calls.append(True)
        return fixture()

    refresh(frozenset({"meraki_mr"}), still_selected=lambda: True, fetch=fetch)
    assert lookup("meraki_mx", "MX84") is None
    assert lookup("meraki_mr", "mr33") is not None
    before = path.read_bytes()
    refresh(PRODUCTS, still_selected=lambda: False, fetch=fetch)
    refresh(frozenset({"meraki_mr"}), still_selected=lambda: True, fetch=fetch)
    assert len(calls) == 1 and path.read_bytes() == before
    previous_evidence = json.loads(before)["evidence"]["meraki_mr"]
    refresh(frozenset({"meraki_mx"}), still_selected=lambda: True, fetch=fetch)
    assert json.loads(path.read_bytes())["evidence"]["meraki_mr"] == previous_evidence
    assert lookup("meraki_mr", "MR33") is not None
    assert lookup("meraki_mx", "MX84") is not None
    now = datetime(2026, 12, 30, tzinfo=UTC)
    row = lifecycle_for_model("cisco", "Meraki MX", "MX84", now=now)
    assert row == {"state": "end_of_support", "end_of_support": "2026-07-21",
                   "support_source": SOURCE, "hardware_eos": "2022-04-07", "hardware_eol_source": SOURCE}
    assert not above_last_train("99.99.99", row)
    assert lifecycle_for_model("cisco", "Meraki MR", "MX84", now=now) == {"state": "unverified"}
    pending = lifecycle_for_model("cisco", "Meraki MX", "MX84", now + timedelta(minutes=15), now=now)
    assert pending and pending["state"] == "pending"
    assert lifecycle_for_model("cisco", "Cisco IOS XE", "MX84", now=now) == {"state": "unverified"}


def test_failed_or_changed_selection_preserves_cache(tmp_path):
    p = tmp_path / "lifecycle.json"
    selected = frozenset({"meraki_mx"})
    refresh(selected, still_selected=lambda: True, path=p, fetch=fixture)
    before = p.read_bytes()
    p.with_suffix(".attempt").unlink(missing_ok=True)
    with pytest.raises(ValueError):
        refresh(PRODUCTS, still_selected=lambda: True, path=p, fetch=lambda: b"<html>not a source</html>")
    assert p.read_bytes() == before
    p.with_suffix(".attempt").unlink(missing_ok=True)
    selection = iter([True, True, True, False])
    refresh(PRODUCTS, still_selected=lambda: next(selection), path=p, fetch=fixture)
    assert p.read_bytes() == before

def test_partial_refresh_cannot_erase_verified_identity(tmp_path):
    p = tmp_path / "lifecycle.json"
    selected = frozenset({"meraki_mr"})
    refresh(selected, still_selected=lambda: True, path=p, fetch=fixture)
    stale = json.loads(p.read_bytes())
    stale["evidence"]["meraki_mr"]["checked_at"] = "2020-01-01T00:00:00+00:00"
    p.write_text(json.dumps(stale))
    previous = p.read_bytes()
    with pytest.raises(ValueError, match="identities disappeared"):
        refresh(selected, still_selected=lambda: True, path=p,
                fetch=lambda: fixture().replace(b"MR36, MR36H,", b"MR36,"))
    assert p.read_bytes() == previous
    assert lookup("meraki_mr", "MR36H", path=p) is not None
