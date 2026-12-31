"""Software applicability from a single CSAF revision.

No customer data or analyst workflow is handled here. UNKNOWN is the default.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from typing import Literal, cast

from beacon.csaf import FUTURE_RELEASE_ISSUE, UPCOMING, normalize_csaf
from beacon.cvrf import normalize_cvrf
from beacon.cvrf_evidence import REVIEWED_CVRF_REVISIONS
from beacon.fix_versions import VERIFIED_RELEASE_FIX, meets_fix_floor
from beacon.fortinet import PRODUCTS, Version
from beacon.fortios_releases import OBSERVED
from beacon.fortios_releases import verified as verified_fortios
from beacon.fortios_reviewed_72_notes import REVIEWED_FORTIOS_722_POSITIVES
from beacon.product_releases import APPLIANCE_OBSERVED, APPLIANCE_PRODUCTS, verified_appliance_build
from beacon.product_releases import PRODUCTS as APPLIANCE_CATALOGS
from beacon.remediation import vendor_remediations
from beacon.remediation_actions import vendor_minimum
from beacon.software_identity import inventory_product

MatchState = Literal["AFFECTED", "NOT_AFFECTED", "UNKNOWN"]
NO_FORTIOS_STATUS_REASON = "advisory has no FortiOS product status"
OUTSIDE_PRODUCT_SCOPE_PREFIX = "outside advisory product scope: "
SCOPE_INVENTORY_PRODUCTS = frozenset({product for product, _ in PRODUCTS.values()} | {"forticlient_ems"})
EXACT_EXCLUSION_PRODUCTS = frozenset({"fortimanager", "fortianalyzer"})
SOURCE_PRODUCT_LABEL = re.compile(
    "^(" + "|".join(re.escape(label) for label in sorted(PRODUCTS, key=len, reverse=True))
    + r")(?=[\s/-]|$)"
)

# The exact official revision says Web Mode (Agentless VPN in 7.6.3+)
# is a configuration prerequisite/mitigation, not a software-range change.
# New revisions and other products require review; never infer exposure from prose.
REVIEWED_EXPOSURE_CHECKS = {
    ("FG-IR-25-934", "856fcae6dfc3600576552cdff7e8bab8198c9d9064527752a39f2f0077626daf",
     "fortios"): "CHECK_SSL_VPN_HISTORY",
    ("FG-IR-26-287", "8d6d921348655c6a1eafc8ecb0731313f00a8b53f20c1c6a153ba2d303864bb9",
     "fortios"): "CHECK_SSL_VPN_WEB_MODE",
}


def reviewed_exposure_check(advisory_id: str, revision: str, product: str) -> str | None:
    key = (advisory_id, revision, product)
    return REVIEWED_EXPOSURE_CHECKS.get(key) or REVIEWED_FIRMWARE_STATUS.get(key)


# Software-only scope reviewed against the exact Fortinet CSAF revisions.
# The additional notes describe configuration, mitigation or detection.
# A future release is not installed evidence, and no check confirms exposure.
REVIEWED_FIRMWARE_STATUS = {
    ("FG-IR-26-288", "811d1091e74a0a9c519b6d89089a57c91b7945ea752331a088f8227cda996d62",
     "fortios"): "CHECK_SSL_VPN_WEB_MODE",
    ("FG-IR-26-289", "385e150662345c19d01b2580f6082b04acf883a3425c5c37a662bf351682feab",
     "fortios"): None,
    ("FG-IR-26-291", "a348e6e56cb800e5db7c98a7f15027e28a531f31baafbd1ccde6d827f477080f",
     "fortios"): "CHECK_IKE_OVER_TLS",
    **{
        (advisory, digest, product): None
        for advisory, digest in (
            ("FG-IR-26-290", "7265c3ecabe632fd5df0b9a067f458a62cd009b8c2dfddf53ddcec801d7375d8"),
            ("FG-IR-26-292", "72a60f17d409d7809a06b28bd3b653e7daf3814c01fa6846665d5a799ff7dd92"),
            ("FG-IR-26-293", "d4390405b93744c16432652ee7f511eddb973c4d812ba47edb2b0ba4f3d3fa71"),
            ("FG-IR-26-231", "890e174637c6061d6fe5c1ff343824d92622bd099f41b360c9787255da55818f"),
            # Both supplier revisions differ only in the recorded release date.
            ("FG-IR-26-219", "0fce4bee8f583bf0bbf1c7338ea62918a545bc3ce3485fc348a1b996328737f0"),
            ("FG-IR-26-219", "2657016fbee5819d6ae412a85655b15ebbdca532d431d5f7cab4c3954d384d9d"),
        )
        for product in ("fortimanager", "fortianalyzer")
    },
}


# Only these shipped, explicitly documented "or above" fix floors were reviewed.
# A floor is scoped to its exact source, product and branch. No upcoming floor.
REVIEWED_FORTIOS_RELEASE_FLOORS = {
    # Fortinet PSIRT FG-IR-26-060 specifies 7.4.11 or above for FortiOS 7.4.
    ("FG-IR-26-060", "d7cf164b4ba52fb51e1e15edc5db79749112dcb1e0b5c2bd478d5d986941be8c"):
        (Version(7, 4, 11),),
    ("FG-IR-25-934", "856fcae6dfc3600576552cdff7e8bab8198c9d9064527752a39f2f0077626daf"):
        (Version(7, 4, 7), Version(7, 6, 2)),
    ("FG-IR-26-193", "b1ce25db3275b1871173d1b057da941d9aa98896a170b6713e4ef6229c26f5c9"):
        (Version(7, 4, 10), Version(7, 6, 5)),
    ("FG-IR-26-195", "8351b808c82741a80f948595603b04c948626f11a462393b35477d6f7b70e909"):
        (Version(7, 6, 7),),
}



# Only exact vendor-confirmed product branches, with the local CSAF revision
# pinned so new or materially changed advisories are not silently excluded.
# See docs/adr/0101-source-backed-fortios-branch-exclusions.md.
REVIEWED_BRANCH_EXCLUSIONS: dict[tuple[str, str, str], dict[tuple[int, int], str]] = {
    ("FG-IR-23-097", "e70362b14fb8e4ebf632ce9458845ac5611bb04f919b5f1a5e744ad519c575ef",
     "fortios"): {
        (7, 4): "/vulnerabilities/0/product_status/known_not_affected/0",
        (7, 6): "/vulnerabilities/0",
    },
}


def reviewed_firmware_status(advisory_id: str, revision: str, product: str) -> bool:
    return (advisory_id, revision, product) in REVIEWED_FIRMWARE_STATUS


# Exact note sets reviewed against official CSAF on 2026-11-27. These notes
# describe fixed-version behavior, a workaround, or configuration exposure;
# none narrows the listed FortiOS software/version status. Any changed note
# falls back to UNKNOWN. See ADR 0060.
REVIEWED_FORTIOS_NOTES = {
    "FG-IR-26-193": "75b3be5bd0dfdc697c733b62ecdd0d7fa58922cc5a22a5c303e61e2034a57a7f",
    "FG-IR-26-195": "83541d1edd773f5fad5541e19e3441fc3bbd48fd0bab231a6c1205d42abf9fd2",
    "FG-IR-26-269": "3513874b3c636492a954cb24ec79ae07de15190cec6fa4b5dd353ec18d518d2a",
    "FG-IR-26-273": "6969f56df8b0ada19b278b901d247c5176f4927c065ca95354057b4837c29f4c",
}

# Other products with a reviewed exact revision. The PSIRT scope and notes
# describe configuration or mitigation separately from the affected software.
REVIEWED_PRODUCT_REVISIONS = {
    ("fortiswitch", "FG-IR-24-255", "867e5e480640153209364ad5ab565e8945211e802d8c60ba806d7a38b0f2d53c"),
    ("fortiswitchmanager", "FG-IR-22-377",
     "2ec7d10b65d1873afc06424835b8856160a2526f6b1fcbbd519a54984d158cef"),
}

# These exact published revisions have complete on-premises status rules.
# Their additional note only reports remediation in the separate Cloud service.
REVIEWED_FORTIMAIL_CLOUD_ONLY = {
    "FG-IR-26-197": "14fd02b0bdc82be0471d694cc63ea4481a60099c7ffd0001fe9bd032aaa5dcd2",
    "FG-IR-26-199": "0f0adea44a004661afc7aa654b95fe28c3fcc7da44e610b790a1e9376f4260d9",
    "FG-IR-26-204": "ffa9ca51246cb6c58e480efd5e2011899ef1a6865ec4298bbac7f5583a62d559",
    "FG-IR-26-205": "0fbf60217235ed28857cb748dfeb5753a649cfffd6dd04933bee8e54f741f13a",
    "FG-IR-26-208": "8f53cf65ba970b9e744639f571cab80e8e709b35fc87d8bc1c2a0df7db174fc8",
    "FG-IR-26-211": "4bda1d7a8dfbd55df5170b6e03c95bfdb3d540b661ef52277eefb7b05d3e357a",
    "FG-IR-26-212": "f024e5019162163494bd6778f8dc27d5a29835e0179d98dc4f13cda52ab0b6c8",
    "FG-IR-26-216": "951efa24f94aa6e40f27ebc944e1b47dd47c7f6a1b0678bb8e27928300b17221",
    "FG-IR-26-218": "e6f34bda7626c0ba07067bcc517e459cf2826ff9987b1257506d8515d7133260",
}


# Review only positive appliance assertions. The exact notes describe
# configuration exposure or mitigation, not a change to the software ranges.
REVIEWED_APPLIANCE_EXPOSURE_NOTES = {
    "FG-IR-26-184": (
        "32d646438ae0ea32dafafabaa992d91989f00acb6a57f05dd9d1ee248e045757",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-202": (
        "0d8a8494481ce6a9f4de13601d9a691c9ae4ab03ade8bbf8d52e7b8ef7cfa90b",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-203": (
        "4418f353606a11965507afd6e36e8573d5dbf9ff5837afd5c36a5027368145c9",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-206": (
        "ff45f4bfd99d3fc3f93dd0b80e94286c01a2caf19bd31d42d5504dd1e8754b5e",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-207": (
        "c54b2378dd33cedce99390f43a2a0a9ff9ef9759733d980304c4587e8e0a4bbc",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-209": (
        "bcbed397f63f0b68c0dedba5954e86c0293b3ddcb9cc5235ffb0901910bf2895",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-213": (
        "ae1420ca441e80f04fa878634b800411f757f7bd8f987f3c1eee30b9f8b501c7",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-217": (
        "abe4fb7efd10c702e3c21fcf5fcb7c49d92561cdc472d12413b2ec6e3cf0e0ac",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-277": (
        "e723346b3a130280d7949714fbfdc0f52421526540ac24a56608ddef83ad513e",
        frozenset({"fortimail"}),
    ),
    "FG-IR-26-251": (
        "b189970d0303464bbae3280bc97fc926fc76b1ed919d3f3bda087e8f71c76bb3",
        frozenset({"fortimanager", "fortianalyzer"}),
    ),
    "FG-IR-26-242": (
        "7825db723b314fb5cf38529fe03582520f924ac2523c99b54237dd9a20272c9d",
        frozenset({"fortimanager", "fortianalyzer"}),
    ),
    "FG-IR-26-163": (
        "62ab83ce6d355d1fe1607036dc07d2e65018c05ad635c77bc306d140e70a88cf",
        frozenset({"fortimanager"}),
    ),
    "FG-IR-26-060": (
        "d7cf164b4ba52fb51e1e15edc5db79749112dcb1e0b5c2bd478d5d986941be8c",
        frozenset({"fortios", "fortimanager", "fortianalyzer"}),
    ),
    "FG-IR-26-220": (
        "20b7669e8921e42b89b017d03801e0221d891cb8b0e2850dc8ff6ca567c9d006",
        frozenset({"fortimanager", "fortianalyzer"}),
    ),
    "FG-IR-26-227": (
        "6cfb00d6fc7933fdac2b54d5f60e113541fd60e78cccf0a3147c86c205f40845",
        frozenset({"fortimanager"}),
    ),
    "FG-IR-26-228": (
        "78e34b54b8a1da65125d2e7047c5e813677000c94cc0f207a2d523685924ed60",
        frozenset({"fortimanager"}),
    ),
    "FG-IR-25-122": (
        "92836a5c089d75f88eb85b00cff1ec47d4d01abdab67296ce0677dc401546ff4",
        frozenset({"fortimail", "fortiswitch"}),
    ),
}
# Independently reviewed PSIRT/CSAF revision pairs for FortiManager 7.4.9.
# The vendor table corroborates the fixed release or explicitly excludes 7.4.
# Do not adjudicate any other product/version or differently hashed revision.
REVIEWED_FMG_749_EXCLUSIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "FG-IR-24-221": (
        "10bc0062173afb84d0d31872b59df38efe28b12fead479a34d84588916e26e95",
        (
            "/vulnerabilities/2/product_status/known_affected/1",
            "/vulnerabilities/2/product_status/known_not_affected/1",
        ),
    ),
    "FG-IR-24-255": (
        "867e5e480640153209364ad5ab565e8945211e802d8c60ba806d7a38b0f2d53c",
        (
            "/vulnerabilities/4/product_status/known_affected/1",
            "/vulnerabilities/4/product_status/known_not_affected/1",
        ),
    ),
    "FG-IR-25-122": (
        "92836a5c089d75f88eb85b00cff1ec47d4d01abdab67296ce0677dc401546ff4",
        (
            "/vulnerabilities/8/product_status/known_affected/1",
            "/vulnerabilities/8/product_status/known_not_affected/1",
        ),
    ),
    "FG-IR-26-190": (
        "0407311e2deabb51f630379b4debaf4bc11e35e67489ea1736da9d5962ebd099",
        (
            "/vulnerabilities/1/product_status/known_affected/1",
            "/vulnerabilities/1/product_status/known_not_affected/2",
        ),
    ),
    "FG-IR-26-237": (
        "732bf83d244836169f7875029c3d5dfc1492404c9ba7f21b570e48c14ec38568",
        (
            "/vulnerabilities/2/product_status/known_not_affected/2",
        ),
    ),
    "FG-IR-26-249": (
        "8bf4746bece3f7968aa5f9669458e25a615ed8cac736dbe0ef18a03b6205aea2",
        (
            "/vulnerabilities/2/product_status/known_not_affected/2",
        ),
    ),
    "FG-IR-26-275": (
        "3c898f3a8125f8a10a5074845f0db6963287d410c3da48ad23d817cb7498ab71",
        (
            "/vulnerabilities/0/product_status/known_affected/2",
            "/vulnerabilities/0/product_status/known_not_affected/2",
        ),
    ),
}

# Independently corroborated exact versions from older plain CVRF exports.
REVIEWED_CVRF_RELEASES = frozenset({
    ("FG-IR-24-009", "f7646a7d1acf57b0ad832537360a19c9597e6c84cedd36b4e976506aaa1391c2",
     "fortimail", Version(7, 4, 4)),
})

REVIEWED_COMPLETE_PRODUCT_SCOPE = {
    # Other reviewed revisions above contain unresolved product identifiers.
    "FG-IR-26-220": "20b7669e8921e42b89b017d03801e0221d891cb8b0e2850dc8ff6ca567c9d006",
}


# Public Fortinet GA release notes (and the official 7.6.8 support article)
# verify these release/build pairs. Other build values remain UNKNOWN.
FORTIOS_GA_BUILDS = {
    Version(7, 2, 2): 1255,
    Version(7, 4, 10): 2867,
    Version(7, 4, 11): 2878,
    Version(7, 4, 12): 2902,
    Version(7, 4, 13): 2933,
    Version(7, 6, 5): 3651,
    Version(7, 6, 6): 3652,
    Version(7, 6, 7): 3704,
    Version(7, 6, 8): 3744,
}

# On-premises FortiAnalyzer release notes verify these exact CMDB strings
# in the already recognized v<version>-build<build> form. See SOURCES.md.
FORTIANALYZER_VERIFIED_BUILDS = {
    "v7.4.8-build2744": Version(7, 4, 8),
    "v7.4.9-build2776": Version(7, 4, 9),
    "v7.4.10-build2778": Version(7, 4, 10),
    "v7.4.11-build2804": Version(7, 4, 11),
}

# Exact FortiSwitchOS GA build pairs verified in the official release notes.
FORTISWITCH_VERIFIED_BUILDS = {
    "v7.4.7-build0914": Version(7, 4, 7),
    "v7.4.8-build0929": Version(7, 4, 8),
}

VERIFIED_INSTALLED_RELEASES = {
    **{("fortianalyzer", raw): version for raw, version in FORTIANALYZER_VERIFIED_BUILDS.items()},
    ("fortianalyzer", "v7.4.7-build2685"): Version(7, 4, 7),
    ("fortiap", "v7.0.7-build0134"): Version(7, 0, 7),
    ("fortiap_w2", "v7.0.7-build0115"): Version(7, 0, 7),
    ("fortiap_w2", "v7.2.4-build0367"): Version(7, 2, 4),
    ("fortiswitch", "v7.0.0-build0022"): Version(7, 0, 0),
    **{("fortiswitch", raw): version for raw, version in FORTISWITCH_VERIFIED_BUILDS.items()},
    ("fortiswitch", "v7.0.0-build022-210415"): Version(7, 0, 0),
}


def redundant_fortianalyzer_platform(product: str, version: str, platform: str | None,
                                     edition: str | None, model: str | None) -> bool:
    # A product label is not a platform qualifier. Restrict this projection to
    # documented FortiAnalyzer builds and inventory without additional qualifiers.
    # https://docs.fortinet.com/document/fortianalyzer/7.4.7/release-notes/723553
    return (product == "fortianalyzer" and isinstance(platform, str)
            and platform.strip().casefold() == "fortianalyzer"
            and edition is None and model is None
            and (product, version) in VERIFIED_INSTALLED_RELEASES)


@dataclass(frozen=True)
class AssetSoftware:
    product: str
    version: str
    platform: str | None = None
    edition: str | None = None
    model: str | None = None


@dataclass(frozen=True)
class Applicability:
    state: MatchState
    exposure: Literal["UNKNOWN"]
    advisory_id: str
    revision_sha256: str
    evidence_pointers: tuple[str, ...]
    reason: str
    fixed_version: str | None = None


def parse_installed_version(product: str, raw: str, model: str | None = None) -> Version:
    """Use only verified release/build pairs; retain the raw asset value."""
    try:
        return Version.parse(raw)
    except ValueError:
        pass
    product = inventory_product("fortinet", product)
    verified = VERIFIED_INSTALLED_RELEASES.get((product, raw))
    if verified is not None:
        return verified
    if product in APPLIANCE_PRODUCTS and (appliance := verified_appliance_build(product, raw, model)):
        return Version.parse(appliance[0])
    if product != "fortios":
        raise ValueError("unsupported installed version or build")
    if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", raw):
        return Version.parse(raw[1:])
    observed = OBSERVED.fullmatch(raw)
    if observed and verified_fortios(observed[1], observed[2], model):
        return Version.parse(observed[1])
    match = re.fullmatch(r"v(\d+\.\d+\.\d+)\.?[FM]-build(\d{4})", raw)
    if not match:
        raise ValueError("unsupported installed version or build")
    version = Version.parse(match[1])
    if FORTIOS_GA_BUILDS.get(version) != int(match[2]):
        raise ValueError("unverified FortiOS release/build pair")
    return version


def reviewed_fixed_release_floor(
    advisory_id: str, revision: str, product: str, raw: str, model: str | None = None,
) -> Version | None:
    floors = REVIEWED_FORTIOS_RELEASE_FLOORS.get((advisory_id, revision))
    if product != "fortios" or not floors:
        return None
    try:
        version = parse_installed_version(product, raw, model)
    except ValueError:
        return None
    return max(
        (floor for floor in floors if version.branch == floor.branch and version >= floor),
        default=None,
    )


def reviewed_release_floor_applies(
    advisory_id: str, revision: str, product: str, raw: str, model: str | None = None,
) -> bool:
    floor = reviewed_fixed_release_floor(advisory_id, revision, product, raw, model)
    return floor is not None and (
        parse_installed_version(product, raw, model) > floor or advisory_id == "FG-IR-26-060"
    )



def reviewed_branch_exclusion(advisory_id: str, revision: str, asset: AssetSoftware) -> str | None:
    branches = REVIEWED_BRANCH_EXCLUSIONS.get((advisory_id, revision, asset.product))
    if not branches or asset.platform is not None or asset.edition is not None:
        return None
    if asset.model is not None and not re.fullmatch(r"FGT[-_ ]?VM", asset.model.strip(), re.IGNORECASE):
        # Do not silently include hardware variants in a plain FortiOS review.
        return None
    try:
        version = parse_installed_version(asset.product, asset.version, asset.model)
    except ValueError:
        return None
    return branches.get(version.branch)


def _rule_matches(rule: dict[str, object], asset: AssetSoftware, version: Version) -> bool:
    if rule.get("syntax_status") != "PARSED_SYNTAX" or rule.get("product") != asset.product:
        return False
    if rule.get("platform") != asset.platform:
        return False
    branch = rule.get("branch")
    if branch is None or tuple(cast(list[int], branch)) != version.branch:
        return False
    kind = rule.get("kind")
    if kind == "ALL_VERSIONS_IN_BRANCH":
        return True
    lower = rule.get("lower")
    upper = rule.get("upper")
    if not isinstance(lower, dict) or not isinstance(upper, dict):
        return False
    start = Version(**lower)
    end = Version(**upper)
    return start <= version <= end


def _notes_allow_software_match(advisory_id: str, revision: str, asset: AssetSoftware,
                                notes: object) -> bool:
    if isinstance(notes, list) and all(
        isinstance(note, dict) and note.get("category") == "summary" for note in notes
    ):
        return True
    if (reviewed_exposure_check(advisory_id, revision, asset.product)
            or reviewed_firmware_status(advisory_id, revision, asset.product)):
        return True
    if (asset.product, advisory_id, revision) in REVIEWED_PRODUCT_REVISIONS:
        return True
    if asset.product == "fortimail" and REVIEWED_FORTIMAIL_CLOUD_ONLY.get(advisory_id) == revision:
        return True
    if asset.product != "fortios" or advisory_id not in REVIEWED_FORTIOS_NOTES:
        return False
    if not isinstance(notes, list):
        return False
    digest = hashlib.sha256(json.dumps(
        notes, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode()).hexdigest()
    return digest == REVIEWED_FORTIOS_NOTES[advisory_id]


def _mentions_fortios(rule: dict[str, object]) -> bool:
    return rule.get("product") == "fortios" or bool(re.match(
        r"^FortiOS(?=(?:\s+(?:>=|\d|upcoming)|[-/]))",
        cast(str, rule["product_id"]),
    ))


def _outside_csaf_product_scope(advisory: dict[str, object], asset: AssetSoftware) -> bool:
    """Recognize non-candidates only from complete, unambiguous product status."""
    if (asset.product not in SCOPE_INVENTORY_PRODUCTS
            or asset.platform is not None or asset.edition is not None):
        return False
    entries = cast(list[dict[str, object]], advisory["entries"])
    if not entries:
        return False
    products: set[str] = set()
    understood_issues: set[str] = set()
    for entry in entries:
        rules = cast(list[dict[str, object]], entry["rules"])
        if not any(rule["source_status"] == "known_affected" for rule in rules):
            return False
        for rule in rules:
            product = rule.get("product")
            if rule.get("syntax_status") == "PARSED_SYNTAX" and isinstance(product, str):
                products.add(product)
            else:
                # The release is not established, but the grammar identifies its exact family.
                # This is scope evidence only, not a version or NOT_AFFECTED decision.
                marker = UPCOMING.fullmatch(cast(str, rule["product_id"]))
                if (rule.get("issue") != FUTURE_RELEASE_ISSUE or rule.get("branch") is None
                        or rule.get("source_status") != "known_not_affected"
                        or marker is None or marker[1] not in PRODUCTS):
                    return False
                products.add(PRODUCTS[marker[1]][0])
                understood_issues.add(f'{rule["pointer"]}: {FUTURE_RELEASE_ISSUE}')
    if set(cast(list[str], advisory["issues"])) != understood_issues or asset.product in products:
        return False
    aliases = [label for label, (product, _) in PRODUCTS.items() if product == asset.product]
    aliases += {
        "fortios": ["FortiGate"], "fortiswitch": ["FortiSwitchOS"],
        "forticlient": ["FortiClient"], "forticlient_ems": ["FortiClient EMS", "EMS"],
    }.get(asset.product, [])
    mention = re.compile(r"(?<![\w])(?:" + "|".join(re.escape(label) for label in aliases) + r")(?![\w])",
                         re.IGNORECASE)
    title = advisory.get("title")
    if isinstance(title, str) and mention.search(title):
        return False
    notes_asset = asset
    if products == {"fortios"}:
        notes_asset = AssetSoftware("fortios", "")
    elif products == {"fortimail"}:
        notes_asset = AssetSoftware("fortimail", "")
    reviewed_scope = REVIEWED_COMPLETE_PRODUCT_SCOPE.get(
        cast(str, advisory["advisory_id"]),
    ) == advisory["raw_sha256"]
    for entry in entries:
        notes = entry.get("notes")
        if not isinstance(notes, list):
            return False
        if not reviewed_scope and not _notes_allow_software_match(
            cast(str, advisory["advisory_id"]), cast(str, advisory["raw_sha256"]),
            notes_asset, notes,
        ):
            return False
        if any(mention.search(str(note.get(key, ""))) for note in notes for key in ("title", "text")):
            return False
    return True


DOCUMENTED_FORTIOS_FIX = "vendor-confirmed FortiOS fix covers this release in the same branch"


def documented_fortinet_floor(
    entries: list[dict[str, object]], asset: AssetSoftware, advisory_id: str, digest: str,
) -> tuple[Version, str] | None:
    """Compare an evidenced Fortinet branch minimum with the recorded version."""
    if (
        asset.product not in {product for product, _ in PRODUCTS.values()}
        or asset.platform is not None
        or asset.edition is not None
    ):
        return None
    try:
        version = parse_installed_version(asset.product, asset.version, asset.model)
    except ValueError:
        return None
    all_rules = [cast(list[dict[str, object]], entry["rules"]) for entry in entries]
    if not all(all_rules):
        return None
    relevant = [index for index, rules in enumerate(all_rules)
                if any(rule.get("product") == asset.product for rule in rules)]
    if len(relevant) != 1:
        return None
    index = relevant[0]
    if not _notes_allow_software_match(advisory_id, digest, asset, entries[index].get("notes")):
        return None
    same_branch = [rule for rule in all_rules[index] if rule.get("product") == asset.product
                   and rule.get("branch") == version.branch]
    affected = [rule for rule in same_branch if rule.get("source_status") == "known_affected"]
    if len(affected) != 1 or affected[0].get("kind") != "INCLUSIVE_RANGE":
        return None
    bound = affected[0].get("upper")
    if not isinstance(bound, dict):
        return None
    upper = Version(**bound)
    if not _rule_matches(affected[0], asset, upper) or version <= upper:
        return None
    normalized: dict[str, object] = {"entries": entries}
    target_text = vendor_minimum(
        normalized, asset.product, f"{upper.major}.{upper.minor}.{upper.patch}", None, None,
        [cast(str, affected[0]["pointer"])], vendor_remediations(normalized),
        allow_implicit_minimum=True,
    )
    if target_text is None:
        return None
    floor = Version.parse(target_text)
    if not meets_fix_floor((version.major, version.minor, version.patch),
                           (floor.major, floor.minor, floor.patch)):
        return None
    # The only second rule for this branch must confirm that exact shipped fix.
    fixed = [rule for rule in same_branch if rule.get("source_status") == "known_not_affected"]
    if len(same_branch) != 2 or len(fixed) != 1 or not _rule_matches(fixed[0], asset, floor):
        return None
    return floor, cast(str, fixed[0]["pointer"])


def fortinet_first_fixed(
    entries: list[dict[str, object]], asset: AssetSoftware, pointers: list[str],
    raw: bytes, source_url: str, advisory_id: str, digest: str,
) -> str | None:
    """Return a shipped vendor upgrade for a current affected assessment, not an inferred range endpoint."""
    try:
        version = parse_installed_version(asset.product, asset.version, asset.model)
    except ValueError:
        return None
    if asset.product == "fortios" and build_qualified_fix(entries, version):
        return None
    if (asset.product in APPLIANCE_PRODUCTS and APPLIANCE_OBSERVED.fullmatch(asset.version)
            and build_qualified_fix(entries, version, APPLIANCE_CATALOGS[asset.product].name)):
        return None
    # Compare the same verified installed release used by the matcher; a GA
    # build observation is not the same string as the vendor's branch minimum.
    normalized: dict[str, object] = {"entries": entries}
    minimum = vendor_minimum(
        normalized, asset.product, f"{version.major}.{version.minor}.{version.patch}",
        asset.platform, asset.edition, pointers, vendor_remediations(normalized),
        allow_implicit_minimum=True,
    )
    if minimum is None:
        return None
    # A target that fixes one CVE must not be suggested if the whole source
    # revision still affects it, has conflicting evidence, or is incomplete.
    confirmed = evaluate_csaf(raw, source_url, replace(asset, version=minimum))
    if (confirmed.advisory_id != advisory_id or confirmed.revision_sha256 != digest
            or confirmed.state != "NOT_AFFECTED"):
        return None
    return minimum


def build_qualified_fix(entries: list[dict[str, object]], version: Version, label: str = "FortiOS") -> bool:
    branch = f"{version.major}.{version.minor}"
    for entry in entries:
        for fix in cast(list[dict[str, object]], entry.get("remediations") or []):
            products = cast(list[str], fix.get("product_ids") or [])
            if fix.get("category") != "vendor_fix" or (products and label not in products):
                continue
            for line in str(fix.get("details", "")).splitlines():
                scope = re.match(r"\s*" + re.escape(label) + r" (\d+\.\d+):", line)
                if scope and scope[1] != branch:
                    continue
                if re.search(r"\bbuild\b|\bbuild[0-9]+|\d+\.\d+\.\d+\.\d+", line, re.I):
                    return True
    return False


def evaluate_csaf(raw: bytes, source_url: str, asset: AssetSoftware) -> Applicability:
    """Use explicit product status; uncertain cases stay UNKNOWN."""
    raw_product = asset.product
    asset = replace(asset, product=inventory_product("fortinet", asset.product))
    advisory = normalize_csaf(raw, source_url)
    advisory_id = cast(str, advisory["advisory_id"])
    digest = cast(str, advisory["raw_sha256"])

    def unknown(reason: str, pointers: tuple[str, ...] = ()) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory_id, digest, pointers, reason)

    if _outside_csaf_product_scope(advisory, asset):
        return unknown(OUTSIDE_PRODUCT_SCOPE_PREFIX + raw_product)

    if asset.product not in {product for product, _ in PRODUCTS.values()}:
        return unknown("unsupported canonical product")
    if asset.product == "forticlient":
        return unknown("FortiClient edition mapping is not verified")
    if redundant_fortianalyzer_platform(
        asset.product, asset.version, asset.platform, asset.edition, asset.model,
    ):
        asset = replace(asset, platform=None)
    if asset.platform is not None or asset.edition is not None:
        return unknown("platform or edition mapping is not verified for this product")
    try:
        version = parse_installed_version(asset.product, asset.version, asset.model)
    except ValueError:
        return unknown("unsupported installed version or build")
    entries = cast(list[dict[str, object]], advisory["entries"])
    fortios_entries = sum(any(_mentions_fortios(rule) for rule in cast(
        list[dict[str, object]], entry["rules"])) for entry in entries)
    if asset.product == "fortios" and entries and fortios_entries == 0:
        return unknown(NO_FORTIOS_STATUS_REASON)
    affected: list[str] = []
    not_affected: list[str] = []
    qualified: list[str] = []
    unparsed_conflicts: list[str] = []
    unparsed_product_status = False
    relevant_entries = 0
    certain_excluded_entries = 0
    reviewed_status = reviewed_firmware_status(advisory_id, digest, asset.product)
    has_empty_entry = False
    labels = [label for label, mapping in PRODUCTS.items() if mapping == (asset.product, asset.platform)]
    exposure_review = REVIEWED_APPLIANCE_EXPOSURE_NOTES.get(advisory_id)
    positive_notes_reviewed = (exposure_review is not None and digest == exposure_review[0]
                               and asset.product in exposure_review[1])
    reviewed_legacy = REVIEWED_FORTIOS_722_POSITIVES.get(advisory_id)
    reviewed_legacy_pointers = (
        reviewed_legacy[1]
        if asset.product == "fortios" and version == Version(7, 2, 2)
        and reviewed_legacy and reviewed_legacy[0] == digest else ()
    )
    for entry in entries:
        notes = entry.get("notes")
        notes_clear = _notes_allow_software_match(advisory_id, digest, asset, notes)
        rules = cast(list[dict[str, object]], entry["rules"])
        has_empty_entry |= not rules
        relevant_entries += any(rule.get("product") == asset.product for rule in rules)
        certain_exclusion = False
        for rule in rules:
            if rule.get("syntax_status") == "UNKNOWN":
                product_id = cast(str, rule["product_id"])
                same_label = any(
                    re.match(rf"^{re.escape(label)}(?=(?:\s+(?:[<>=]|\d|upcoming)|[-/]|$))", product_id)
                    for label in labels
                )
                if asset.product in EXACT_EXCLUSION_PRODUCTS:
                    source_label = SOURCE_PRODUCT_LABEL.match(product_id)
                    same_label = source_label is not None and source_label[1] in labels
                # Only recognized future release markers carry a branch while UNKNOWN.
                unresolved_branch = cast(tuple[int, int] | None, rule.get("branch"))
                if unresolved_branch is not None and unresolved_branch != version.branch:
                    continue
                numeric_version = f"{version.major}.{version.minor}.{version.patch}"
                same_version = re.search(rf"(?<!\d){re.escape(numeric_version)}(?!\d)", product_id)
                all_branch = f"{version.major}.{version.minor} all versions" in product_id
                unparsed_product_status = unparsed_product_status or bool(same_label)
                if same_label and (same_version or all_branch):
                    unparsed_conflicts.append(cast(str, rule["pointer"]))
                continue
            if not _rule_matches(rule, asset, version):
                continue
            pointer = cast(str, rule["pointer"])
            if rule["source_status"] == "known_affected":
                if notes_clear or positive_notes_reviewed or pointer in reviewed_legacy_pointers:
                    affected.append(pointer)
                else:
                    qualified.append(pointer)
            elif rule["source_status"] == "known_not_affected":
                (not_affected if notes_clear else qualified).append(pointer)
                certain_exclusion |= notes_clear and (
                    rule["kind"] == "EXACT_VERSION"
                    or reviewed_status and rule["kind"] == "ALL_VERSIONS_IN_BRANCH"
                )
            else:
                qualified.append(pointer)
        certain_excluded_entries += certain_exclusion
    if (affected and not_affected) or unparsed_conflicts:
        return unknown(
            "conflicting or unparsed product status",
            tuple(affected + not_affected + unparsed_conflicts),
        )
    # Build-qualified guidance must never collapse to a version-only exclusion.
    # Special branch builds are not numerically ordered against GA builds.
    if not affected and asset.product == "fortios" and build_qualified_fix(entries, version):
        return unknown("build-specific fix requires verified branch evidence")
    if (not affected and asset.product in APPLIANCE_PRODUCTS and APPLIANCE_OBSERVED.fullmatch(asset.version)
            and build_qualified_fix(entries, version, APPLIANCE_CATALOGS[asset.product].name)):
        return unknown("build-specific fix requires verified branch evidence")
    if (asset.product == "fortios" and fortios_entries == 1 and not has_empty_entry
        and not affected and not unparsed_product_status):
        floor = reviewed_fixed_release_floor(advisory_id, digest, asset.product, asset.version, asset.model)
        if floor is not None and reviewed_release_floor_applies(
            advisory_id, digest, asset.product, asset.version, asset.model
        ):
            pointers = tuple(
                cast(str, rule["pointer"])
                for entry in entries
                for rule in cast(list[dict[str, object]], entry["rules"])
                if rule.get("source_status") == "known_not_affected"
                and rule.get("kind") == "EXACT_VERSION"
                and _rule_matches(rule, asset, floor)
            )
            # The pinned PSIRT table corroborates this one release rule only.
            if len(pointers) == 1 and set(qualified + not_affected) <= set(pointers):
                return Applicability(
                    "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, pointers,
                    "reviewed Fortinet fix covers this release in the same branch",
                )
    if not affected and not qualified and not unparsed_product_status:
        documented = documented_fortinet_floor(entries, asset, advisory_id, digest)
        if documented is not None:
            floor, pointer = documented
            if set(not_affected) <= {pointer}:
                return Applicability(
                    "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, (pointer,),
                    DOCUMENTED_FORTIOS_FIX if asset.product == "fortios" else VERIFIED_RELEASE_FIX,
                    f"{floor.major}.{floor.minor}.{floor.patch}",
                )
    if qualified:
        return unknown("unresolved advisory notes or status",
                       tuple(affected + not_affected + qualified))
    if affected:
        return Applicability(
            "AFFECTED", "UNKNOWN", advisory_id, digest, tuple(affected),
            "explicit known_affected rule matches installed product and version",
        )
    reviewed_exclusion = REVIEWED_FMG_749_EXCLUSIONS.get(advisory_id)
    if (asset.product == "fortimanager" and version == Version(7, 4, 9)
        and reviewed_exclusion is not None and reviewed_exclusion[0] == digest
        and not has_empty_entry and not unparsed_product_status):
        source_pointers = {
            cast(str, rule["pointer"]) for entry in entries
            for rule in cast(list[dict[str, object]], entry["rules"])
            if rule.get("product") == "fortimanager"
            and rule.get("source_status") in {"known_affected", "known_not_affected"}
            and tuple(cast(list[int], rule.get("branch") or [])) == version.branch
            and rule.get("syntax_status") == "PARSED_SYNTAX"
        }
        if reviewed_exclusion[1] and set(reviewed_exclusion[1]) <= source_pointers:
            return Applicability(
                "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, reviewed_exclusion[1],
                "reviewed Fortinet PSIRT table excludes FortiManager 7.4.9",
            )
    complete_exclusion = asset.product == "fortios" and fortios_entries == 1
    complete_exclusion |= (
        asset.product in EXACT_EXCLUSION_PRODUCTS and certain_excluded_entries == relevant_entries
        and not has_empty_entry
    )
    if complete_exclusion and not_affected and not unparsed_product_status:
        return Applicability(
            "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, tuple(not_affected),
            "explicit known_not_affected rules cover installed product and version",
        )
    branch_exclusion = reviewed_branch_exclusion(advisory_id, digest, asset)
    if branch_exclusion:
        return Applicability(
            "NOT_AFFECTED", "UNKNOWN", advisory_id, digest, (branch_exclusion,),
            "Fortinet confirms this FortiOS branch is not affected",
        )
    if not_affected:
        return unknown("explicit not-affected status requires review", tuple(not_affected))
    return unknown("no complete affected or unaffected conclusion for this asset")


def evaluate_cvrf(raw: bytes, source_url: str, asset: AssetSoftware) -> Applicability:
    """Use explicit affected releases in reviewed XML. Absence and exclusions stay unknown."""
    asset = replace(asset, product=inventory_product("fortinet", asset.product))
    advisory = normalize_cvrf(raw, source_url)

    def unknown(reason: str, pointers: tuple[str, ...] = ()) -> Applicability:
        return Applicability("UNKNOWN", "UNKNOWN", advisory.advisory_id, advisory.sha256, pointers, reason)

    if asset.platform is not None or asset.edition is not None or asset.product == "forticlient":
        return unknown("CVRF asset qualifiers require source review")
    try:
        version = parse_installed_version(asset.product, asset.version, asset.model)
    except ValueError:
        return unknown("unsupported installed version or build")
    assertions = [status for entry in advisory.vulnerabilities for status in entry.statuses]
    matches = [status for status in assertions if status.product is not None
               and status.product.product == asset.product and status.product.platform is None
               and status.product.version == version]
    if not matches:
        return unknown("no exact CVRF affected release")
    pointers = tuple(status.pointer for status in matches)
    if advisory.issues or any(status.assertion != "Known Affected" for status in matches):
        return unknown("unresolved or conflicting CVRF product status", pointers)
    exact_release = (advisory.advisory_id, advisory.sha256, asset.product, version)
    if ((advisory.advisory_id, advisory.sha256) not in REVIEWED_CVRF_REVISIONS
        and exact_release not in REVIEWED_CVRF_RELEASES):
        return unknown("CVRF applicability requires review of this source revision", pointers)
    return Applicability("AFFECTED", "UNKNOWN", advisory.advisory_id, advisory.sha256, pointers,
                         "explicit reviewed CVRF affected status matches installed release")
