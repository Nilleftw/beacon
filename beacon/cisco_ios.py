"""Traditional IOS train/release identity, separate from IOS XE."""

from __future__ import annotations

import re

CISCO_IOS_MATCHER_REVISION = "ios-train-service-pack-v4"
# Only these checksum-verified revisions have model-independent IOS scope
# in their Vulnerable Products notes. Exposure conditions are not assessed.
REVIEWED_IOS_REVISIONS = {
    ("cisco-sa-ios-webui-HfwnRgk",
     "3827ee335457fee6f555d9a49a9fa7c51d22cd945d25d2c11bde8f0374a40c39"),
    ("cisco-sa-ios-dhcpv6-dos-44cMvdDK",
     "65b4d3b94d12ac92494ed6e0a4b49981e7cc42bd895d421d15ba95fc9e2d70f4"),
    ("cisco-sa-ios-http-dos-sbv8XRpL",
     "9eadb52a78914354765e4fd16ffa3b5c804a7295a01d457099dd8f1c4c4c6d03"),
    ("cisco-sa-ios-xmcp-thbAr34t",
     "bdd553816646d98297b06f0d19083fcab638bde5f1a3b4a52690613af62e3626"),
    ("cisco-sa-ios-bgp-evpn-dos-LNfYJxfF",
     "22cb174299dd995452938b2c92495819fcd5fc64b12a014748039b7e424ccc26"),
    ("cisco-sa-ios-tacacs-hdB7thJw",
     "b6c9fed9a3ed9e3b9642e5bdadb6a1043dbf51f7ac8d297a32dcb3247ef32dea"),
    ("cisco-sa-ios-cli-EB7cZ6yO",
     "00197d0c4aedf921ad075591b0b3f266c8deb80cc9da934fc27d207ea3d96cc0"),
}

# Kept here with the IOS registry so offline source sampling can exclude
# already-reviewed IOS XE IDs without importing the full matcher.
REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS = {
    ("cisco-sa-ios-webui-HfwnRgk",
     "3827ee335457fee6f555d9a49a9fa7c51d22cd945d25d2c11bde8f0374a40c39"),
    ("cisco-sa-iosxe-snmp-dos-ZAqNm4MD",
     "17e3cf4f6dc28390f169f6cfc91dc3dfc7a80525ca67da5a5bde2d8d7fece102"),
    ("cisco-sa-ios-xmcp-thbAr34t",
     "bdd553816646d98297b06f0d19083fcab638bde5f1a3b4a52690613af62e3626"),
    ("cisco-sa-ios-bgp-evpn-dos-LNfYJxfF",
     "22cb174299dd995452938b2c92495819fcd5fc64b12a014748039b7e424ccc26"),
    ("cisco-sa-ios-tacacs-hdB7thJw",
     "b6c9fed9a3ed9e3b9642e5bdadb6a1043dbf51f7ac8d297a32dcb3247ef32dea"),
    ("cisco-sa-ios-cli-EB7cZ6yO",
     "00197d0c4aedf921ad075591b0b3f266c8deb80cc9da934fc27d207ea3d96cc0"),
    ("cisco-sa-iosxe-tls-dos-TVgLDEZL",
     "cdaed44368d30b4927a7231d32df0ebf2ce73feba79c5548d0cd04b026bf01f4"),
    ("cisco-sa-ios-webui-priv-esc-K8zvEWM",
     "b7b794bfb84591fa028f6ed2bd53831d16db9a1874ba43cc4fe93b33cfa25098"),
    ("cisco-sa-ios-xe-webui-multi-vfTkk7yr",
     "2c9a855c7b21e7afd5be14a83c08c28d38314504f0bd392a8e66882f43280c10"),
    ("cisco-sa-ios-xe-cmd-inject-rPJM8BGL",
     "1856daf6f4435188d785970f092aba7f2f91e7df17221af347f7cc41bcf7934f"),
}

# These observed advisories have restricted hardware scope but no approved
# model/release combinations yet. Keep every revision fail-closed, including
# model-less IOS XE inventory. IDs are case-folded for this negative gate.
RESTRICTED_IOS_ADVISORY_IDS = frozenset({
    "cisco-sa-ios-lpwa-access-cxsd7pra",
    "cisco-sa-ios-lua-rce-7vejx4f",
    "cisco-sa-ios-invalid-url-dos-nvxszf6u",
    # Cisco Software Checker is release-wide, not hardware-specific.
    "cisco-sa-9800cl-openscep-sb4xtxzp",
    "cisco-sa-sisf-dos-zgwt4ddy",
    "cisco-sa-vlan-dos-27pur5rt",
    "cisco-sa-asr903-rsp3-arp-dos-wmfzdvjz",
    "cisco-sa-cat9k-acl-l4k7vxgd",
    "cisco-sa-nbar-dos-lavwtmet",
    "cisco-sa-wlc-file-uplpd-rhzg9ufc",
    "cisco-sa-wlc-wncd-hfgmsfsd",
    "cisco-sa-wlc-wncd-p6gvt6hl",
    "cisco-sa-xe-secureboot-bypass-b6uyxysz",
})
# The PROFINET advisory has hardware restrictions outside its product tree.
# The reviewed combinations are an independently documented subset, not a range.
PROFINET_COMMON = frozenset({"15.2(5)E2", "15.2(5)E2c", "15.2(7)E"})
# Scope changes must invalidate only decisions for these specific advisories.
CATALYST_PORT_ADVISORY = "cisco-sa-cat9k-PtmD7bgy"
WLC_DOS_ADVISORY = "cisco-sa-wlc-dos-hnX5KGOm"
UPDATED_XE_SCOPES = frozenset({
    CATALYST_PORT_ADVISORY.casefold(), WLC_DOS_ADVISORY.casefold(), "cisco-sa-wlc-file-uplpd-rhzg9ufc",
})
EXPANDED_XE_SCOPES = frozenset({
    "cisco-sa-wlc-file-uplpd-rhzg9ufc", "cisco-sa-xe-secureboot-bypass-b6uyxysz",
    "cisco-sa-sisf-dos-zgwt4ddy", "cisco-sa-vlan-dos-27pur5rt",
})
# Only concrete model PIDs listed in the matching vendor branch release notes.
# 17.12 controller release notes list the full hardware/cloud PIDs; 17.9
# Catalyst 9200 release notes list the hardware models and ordering variants.
_WLC_1712 = ("C9800-CL-K9", "C9800-80-K9", "C9800-40-K9", "C9800-L-C-K9", "C9800-L-F-K9")
_C9200_179 = (
    "C9200-24T", "C9200-48T", "C9200-24P", "C9200-48P",
    "C9200L-24P-4G", "C9200L-24P-4X", "C9200L-24T-4G", "C9200L-24T-4X",
    "C9200L-48P-4G", "C9200L-48P-4X", "C9200L-48T-4G", "C9200L-48T-4X",
)
# Explicit non-vulnerable hardware identified by these exact vendor revisions.
# C9300 switches may run an embedded WLC; a switch PID alone cannot exclude it.
REVIEWED_IOS_XE_EXCLUDED_MODELS = {
    ("cisco-sa-wlc-file-uplpd-rHZG9UfC",
     "2d2243f7a97017adacd8ff6c3818d3c2d7f32a585673c33075fe85e85f67813c"): frozenset(
        model + variant for model in _C9200_179 for variant in ("", "-A", "-E")
    ),
    ("cisco-sa-xe-secureboot-bypass-B6uYxYSZ",
     "ff602fd51c363791599a3dbaf89fb05a9d6425b6778a73f365ba7bec1368fe9f"): frozenset(_WLC_1712),
}
REVIEWED_IOS_MODEL_SCOPES = {
    ("cisco-sa-wlc-file-uplpd-rHZG9UfC",
     "2d2243f7a97017adacd8ff6c3818d3c2d7f32a585673c33075fe85e85f67813c"): frozenset(
        ("ios_xe", model, release)
        for model in _WLC_1712 for release in ("17.12.1", "17.12.2", "17.12.3")
    ),
    ("cisco-sa-xe-secureboot-bypass-B6uYxYSZ",
     "ff602fd51c363791599a3dbaf89fb05a9d6425b6778a73f365ba7bec1368fe9f"): frozenset(
        ("ios_xe", model + variant, release)
        for model in _C9200_179 for variant in ("", "-A", "-E")
        for release in ("17.9.1", "17.9.1a", "17.9.2", "17.9.3", "17.9.4", "17.9.4a",
                        "17.9.5", "17.9.5b", "17.9.6", "17.9.6a")
    ),
    (WLC_DOS_ADVISORY,
     "4dc7bec6876dae8397280389f79634075d1d3f3720211e79fcb08ce9d56a556e"): frozenset(
        ("ios_xe", model, release)
        for model in ("CW9800H", "CW9800M")
        for release in ("17.14.1", "17.15.1", "17.15.2", "17.15.2b", "17.15.3", "17.15.4",
                        "17.15.4d", "17.16.1", "17.17.1", "17.18.1")
    ),
    (CATALYST_PORT_ADVISORY,
     "d706f4d9ca00514b53972dc66191c4fd005722e39d47b35d0479e3e36d3d12fa"): frozenset({
        ("ios_xe", "C9300-48P", "17.9.1"),
    }),
    ("cisco-sa-bootp-WuBhNBxA",
     "cbfc2fe4ba476331ae65129851c2e64f0e7e11ff8b089c2721bc729482dbb2db"): frozenset({
        ("ios_xe", "C9300-48P", "17.9.1"),
    }),
    ("cisco-sa-ios-profinet-dos-65qYG3W5",
     "666361d3da95514da5b50134e2d815c3436f90181cbb79218d38f96aa12d9386"): frozenset(
        {("ios", "IE-2000-16TC-G-E", release) for release in PROFINET_COMMON}
        | {("ios", "IE-4000-4GC4GP4G-E", release)
           for release in PROFINET_COMMON | {"15.2(7)E0b", "15.2(7a)E0b"}}
    ),
}
IOS_RELEASE = re.compile(r"([0-9]+)\.([0-9]+)\(([0-9]+[a-z]?)\)([A-Z]+)([0-9]*(?:[a-z][0-9]*)?)")


def ios_release(version: str) -> tuple[str, str] | None:
    """Return exact train and service pack, with no case or digit normalization."""
    match = IOS_RELEASE.fullmatch(version)
    if match is None:
        return None
    return f"{match[1]}.{match[2]}{match[4]}", version
