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
    "cisco-sa-asr903-rsp3-arp-dos-wmfzdvjz",
    "cisco-sa-cat9k-acl-l4k7vxgd",
    "cisco-sa-nbar-dos-lavwtmet",
    "cisco-sa-wlc-wncd-hfgmsfsd",
    "cisco-sa-wlc-wncd-p6gvt6hl",
    "cisco-sa-xe-secureboot-bypass-b6uyxysz",
})
# The PROFINET advisory has hardware restrictions outside its product tree.
# The reviewed combinations are an independently documented subset, not a range.
PROFINET_COMMON = frozenset({"15.2(5)E2", "15.2(5)E2c", "15.2(7)E"})
REVIEWED_IOS_MODEL_SCOPES = {
    ("cisco-sa-cat9k-PtmD7bgy",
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
