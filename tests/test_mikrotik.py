from copy import deepcopy

import pytest

from beacon.mikrotik import authoritative, evaluate_row, version
from beacon.mikrotik_catalog import MODEL_URLS, build_catalog, parse_model, parse_releases


def scope(*bounds, default="unaffected", vendor="Mikrotik", kind="custom"):
    return {
        "vendor": vendor,
        "product": "RouterOS",
        "defaultStatus": default,
        "versions": [
            {"status": "affected", "version": lo, "lessThan": hi, "versionType": kind} for lo, hi in bounds
        ],
    }


def reviewed_cna():
    return {
        "providerMetadata": {"orgId": "4bb8329e-dd38-46c1-aafb-9bf32bcb93c6"},
        "references": [{"url": "https://mikrotik.com/supportsec/september-2026-vulnerability/"}],
        "affected": [scope(("7.24", "7.24.3"), ("7.0.0", "7.23.6"))],
    }


def test_vendor_corroboration_binds_identity_and_exact_scope():
    cna = reviewed_cna()
    assert authoritative(cna, "CVE-2026-67278")
    assert not authoritative(cna, "CVE-2026-67277")
    assert not authoritative(cna, "CVE-2026-1234")
    for field, update in [
        ("affected", [scope(("7.24", "7.24.2"), ("7.0.0", "7.23.6"))]),
        ("providerMetadata", {"orgId": "other"}),
        ("references", [{"url": "https://mikrotik.com/supportsec/unrelated/"}]),
        (
            "references",
            [{"url": "https://mikrotik.com.evil.example/supportsec/september-2026-vulnerability/"}],
        ),
    ]:
        changed = deepcopy(cna)
        changed[field] = update
        assert not authoritative(changed, "CVE-2026-67278")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("7.24", (7, 24, 0)),
        ("7.24.0", (7, 24, 0)),
        ("6.49.21", (6, 49, 21)),
        ("7.24rc1", None),
        ("7.24beta3", None),
        ("7.24.1 long-term", None),
        ("7.24.01", None),
        ("7.24.1.0", None),
        ("0", None),
        (None, None),
    ],
)
def test_version(raw, expected):
    assert version(raw) == expected


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        ("7.24.2", ("affected", "7.24.3", "/versions/0")),
        ("7.24", ("affected", "7.24.3", "/versions/0")),
        ("7.23.4", ("affected", "7.23.6", "/versions/1")),
        ("7.23.6", ("unaffected", None, "/defaultStatus")),
        ("7.24.3", ("unaffected", None, "/defaultStatus")),
        ("7.20", ("affected", None, "/versions/1")),
        ("7.25", None),
        ("6.49.23", None),
        ("7.24rc1", None),
    ],
)
def test_separate_train_floors(installed, expected):
    assert evaluate_row(reviewed_cna()["affected"][0], installed) == expected


def test_unknown_default_never_invents_fix():
    row = scope(
        ("6.0.0", "6.49.21"),
        ("7.0.0", "7.23.4"),
        ("7.24.0", "7.24.2"),
        default="unknown",
        vendor="MikroTik",
        kind="semver",
    )
    assert evaluate_row(row, "6.49.20") == ("affected", None, "/versions/0")
    assert evaluate_row(row, "6.49.21") is None
    assert evaluate_row(row, "7.23.4") is None


def test_qualified_or_malformed_or_conflicting_rows_are_unknown():
    row = scope(("7.24", "7.24.3"))
    for addition in [
        {"platforms": ["RB750Gr3"]},
        {"modules": ["container"]},
        {"product": "RouterOS CHR"},
        {
            "versions": [
                {"version": "7.24", "status": "affected", "versionType": "custom", "lessThan": "7.24.*"}
            ]
        },
        {"versions": row["versions"] + [{"version": "7.24.1", "status": "unaffected"}]},
        {"versions": row["versions"] + [{"version": "7.24.2", "status": "unknown", "changes": []}]},
        {
            "versions": [
                {"version": "6.49", "status": "affected", "versionType": "custom", "lessThan": "7.24.3"}
            ]
        },
    ]:
        assert evaluate_row({**row, **addition}, "7.24.1") is None
    assert evaluate_row(scope(("7.24", "7.24.3")), "7.23.9") is None


def header(value, channels, on="2026-01-01", key=None):
    return (
        f'<div data-changelog-version="{value}" wire:key="{key or "routeros-" + value}">'
        f'<div class="changelog-header"><span>{value}</span>'
        + "".join(f"<div>{channel}</div>" for channel in channels)
        + f"<span>{on}</span></div></div>"
    )


def page(code, os="RouterOS"):
    return (
        f"<ul><li><span>Product code</span><span>{code}</span></li>"
        f"<li><span>Operating System</span><span>{os}</span></li></ul>"
    ).encode()


def test_catalog_no_unverified_model_release_or_lifecycle_claims():
    raw = (
        header("7.24.3", ["Stable"]) + header("7.23.6", ["Long-term"]) + header("7.25rc1", ["Testing"])
    ).encode()
    models = [
        page("RB6011UiG+S+RM", "RouterOS v7"),
        page("RB750Gr3"),
        page("RB911G-5HPnD"),
        page("RB941-2nD"),
        page("RBcAP2nD"),
        page("CCR2004-16G-2S+", "RouterOS v7"),
        page("CCR2116-12G-4S+", "RouterOS v7"),
        page("CRS326-24S+2Q+RM", "RouterOS v7 / SwitchOS"),
        page("CRS326-24G-2S+IN", "RouterOS / SwitchOS"),
        page("RB3011UiAS-RM", "RouterOS v7"),
        page("RB2011UiAS-IN"),
        page("RB450"),
        page("RB1100Dx4", "RouterOS"),
        page("RB750UPr2", "RouterOS"),
        page("RB750r2", "RouterOS"),
        page("RB960PGS", "RouterOS"),
        page("RB960PGS-PB", "RouterOS"),
        page("RBcAPGi-5acD2nD", "RouterOS"),
        page("cAPGi-5HaxD2HaxD", "RouterOS v7"),
        page("CCR2004-16G-2S+PC", "RouterOS v7"),
        page("CCR2004-1G-12S+2XS", "RouterOS v7"),
        page("CCR2004-1G-2XS-PCIe", "RouterOS v7"),
        page("CCR2216-1G-12XS-2XQ", "RouterOS v7"),
        page("CRS305-1G-4S+IN", "RouterOS / SwitchOS"),
        page("CRS309-1G-8S+IN", "RouterOS / SwitchOS"),
        page("CRS310-8G+2S+IN", "RouterOS v7 / SwitchOS"),
        page("CRS317-1G-16S+RM", "RouterOS / SwitchOS"),
        page("CRS328-24P-4S+RM", "RouterOS / SwitchOS"),
        page("CRS504-4XQ-IN", "RouterOS v7"),
        page("C52iG-5HaxD2HaxD-TC", "RouterOS v7"),
        page("C53UiG+5HPaxD2HPaxD", "RouterOS v7"),
        page("E50UG", "RouterOS v7"),
        page("RB760iGS", "RouterOS"),
        page("E60iUGS", "RouterOS v7"),
        page("L009UiGS-RM", "RouterOS v7"),
        page("RB1100x4", "RouterOS"),
        page("RB4011iGS+RM", "RouterOS v7"),
        page("RB5009UPr+S+OUT", "RouterOS v7"),
        page("RB5009UG+S+IN", "RouterOS v7"),
        page("RB5009UPr+S+IN", "RouterOS v7"),
        page("wAPG-5HaxD2HaxD", "RouterOS v7"),
    ]
    catalog = build_catalog(raw, *models)
    assert len(catalog["sources"]) == 42
    assert len(catalog["models"]) == 41
    assert catalog["unresolved_model_groups"] == ["Complete model/release matrix unavailable"]
    assert len({row["name"].casefold() for row in catalog["models"]}) == 41
    assert [row["version"] for row in catalog["releases"]] == ["7.24.3", "7.23.6"]
    assert all(not row["models"] and not row.get("vendor_eol") for row in catalog["releases"])
    assert all(not row["compatibility_known"] and not row.get("vendor_eol") for row in catalog["models"])


@pytest.mark.parametrize(
    "raw",
    [
        "",
        header("7.24.3", ["Stable"]),
        header("7.24.3", ["Stable"]) + header("7.23.6", ["Long-term"], on="2026-99-99"),
        header("7.24.3", ["Stable"], key="winbox-7.24.3"),
        header("7.24", ["Stable"]) + header("7.24.0", ["Long-term"]),
        header("7.24.3", ["Stable"]) + header("7.24.3", ["Long-term"]),
        header("7.24rc1", ["Stable"]) + header("7.23.6", ["Long-term"]),
    ],
)
def test_bad_catalog_fails_closed(raw):
    with pytest.raises(ValueError):
        parse_releases(raw.encode())


@pytest.mark.parametrize(
    "raw",
    [
        page("RB260GS", "MikroTik SwOS"),
        page("RB750Gr3", "SwOS"),
        page("RB750Gr3", "RouterOS v7 (Special ROSE edition)"),
        page("RB750Gr3", "RouterOS / SwOS"),
        page("not-RB750Gr3"),
        page("RB750Gr3") + page("RB750Gr3"),
    ],
)
def test_unverified_model_fails_closed(raw):
    with pytest.raises(ValueError):
        parse_model(raw, MODEL_URLS[1])
