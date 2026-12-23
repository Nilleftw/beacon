"""Cisco Secure Firewall applicability evidence from exact CSAF relationships."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

CISCO_FIREWALL_MATCHER_REVISION = "cisco-firewall-installed-on-v13"
FIREWALL_PRODUCTS = {
    "asa": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
    "ftd": "Cisco Secure Firewall Threat Defense (FTD) Software",
}
ASA_5500X_SERIES = "Cisco ASA 5500-X Series Firewalls"
# Cisco's ASA compatibility matrix identifies the final supported train per
# chassis. Keep individual identities even when CSAF only names the series.
_ASA_5500X_FINAL_TRAINS = {
    **dict.fromkeys(("5506-X", "5506H-X", "5506W-X", "5508-X", "5516-X"), (9, 16)),
    **dict.fromkeys(("5525-X", "5545-X", "5555-X"), (9, 14)),
    **dict.fromkeys(("5512-X", "5515-X"), (9, 12)),
}


def _asa_chassis(model: str | None) -> str:
    return (model or "").strip().upper().removeprefix("CISCO ").removeprefix("ASA").lstrip()


def asa_5500x_final_train(model: str | None) -> tuple[int, int] | None:
    return _ASA_5500X_FINAL_TRAINS.get(_asa_chassis(model))


def asa_5500x_platform_matches(model: str | None, platform: str | None) -> bool:
    if platform in (None, ""):
        return True
    key = platform.strip().upper()
    return (key in {ASA_5500X_SERIES.upper(), "ASA 5500-X SERIES FIREWALLS", "ASA5500X"}
            or _asa_chassis(platform) == _asa_chassis(model))


def asa_train_within(version: str, final_train: tuple[int, int]) -> bool:
    major, minor = version.split(".")[:2]
    return (int(major), int(minor)) <= final_train


HARDWARE_SERIES = {
    **dict.fromkeys(("FPR-1010", "FPR-1120", "FPR-1140", "FPR-1150"), "Cisco Firepower 1000 Series"),
    **dict.fromkeys(("FPR-2110", "FPR-2120", "FPR-2130", "FPR-2140"), "Cisco Firepower 2100 Series"),
    **dict.fromkeys(("FPR-3110", "FPR-3120", "FPR-3130", "FPR-3140"), "Cisco Secure Firewall 3100 Series"),
    **dict.fromkeys(("FPR-4215", "FPR-4225", "FPR-4245"), "Cisco Secure Firewall 4200 Series"),
    **dict.fromkeys(
        ("FPR-4110", "FPR-4112", "FPR-4115", "FPR-4120", "FPR-4125", "FPR-4140", "FPR-4145", "FPR-4150"),
        "Cisco Firepower 4100 Series",
    ),
    **dict.fromkeys(
        ("CSF-1210CE", "CSF-1210CP", "CSF-1220CX", "CSF-1230", "CSF-1240", "CSF-1250",
         "CSF1210CE", "CSF1210CP", "CSF1220CX", "CSF1230", "CSF1240", "CSF1250"),
        "Cisco Secure Firewall 1200 Series",
    ),
    "ASAV": "Cisco Adaptive Security Virtual Appliance (ASAv)",
    "FTDV": "Cisco Secure Firewall Threat Defense Virtual",
    "VFTD": "Cisco Secure Firewall Threat Defense Virtual",
}
# Exact chassis PIDs from Cisco's Firepower 1010/1100 hardware guides.
# Factory image in a PID is not evidence of the currently installed software.
FIREPOWER_CHASSIS_PIDS = {
    "FPR1010-ASA-K9": "FPR-1010",
    "FPR1010-NGFW-K9": "FPR-1010",
    "FPR1120-NGFW-K9": "FPR-1120",
    "FPR1140-NGFW-K9": "FPR-1140",
    "FPR1140": "FPR-1140",
    "FPR1140-ASA-K9": "FPR-1140",
    "FPR4110": "FPR-4110",
    "FPR-4110-K9": "FPR-4110",
    "FPR1150-NGFW-K9": "FPR-1150",
}
VIRTUAL_SOFTWARE = {"ASAV": "asa", "FTDV": "ftd", "VFTD": "ftd"}

# The two demo inputs stay stable when the applicability registry expands.
FIREWALL_DEMO_REVISIONS = {
    ("cisco-sa-asa-ftd-logging-dos-ZXXNesfN",
     "e918f20c1863482001e89b4cc22e64de8d2592a4c8a9afb5a16c1a724ced5084"),
    ("cisco-sa-asaftd-tcpdns-dos-p6dUnjr5",
     "448dbf8266c4d4aa4c6d71e53b5022aafc3b5433a315111fb4df0fe8b789b6a9"),
}
# Checksum-verified exports: exact known-affected ASA relations only. Missing
# affected status is not a clearance. Mixed documents do not narrow other families.
ASA_SSLVPN_AUTHBYPASS_REVISION = (
    "cisco-sa-asaftd-authbypass-h79qD82x",
    "0c8d99c8172218f69cab403049d45627af166cd6b29c266e0ea28a162e84fc40",
)
REVIEWED_CLOSED_ASA_POSITIVES = frozenset({
    ASA_SSLVPN_AUTHBYPASS_REVISION,
    ("cisco-sa-asaftd-ssltls-dos-eHw76vZe",
    "b9e49592a4ffd6265fb1884e9f67a9236ac043337c214e178cc745aa23039e10",
    ),
    ("cisco-sa-asaftd-saml-bypass-KkNvXyKW",
     "da6f89af413766a2be82c61af539e90d3527595acff035bd4faf677f0a7417ad"),
    ("cisco-sa-asaftd-ikev2-dos-9FgEyHsF",
     "a52835ad0b6c922ccb4aced5bcad3c0055bba87228a0973640ed39b8e903e49b"),
    ("cisco-sa-asaftd-persist-rce-FLsNXF4h",
     "44d6b0a3b228e5a11a7d8a0b8262da61be3e23b6f243948b62ad8ae25174c71b"),
    ("cisco-sa-asaftd-webvpn-dos-hOnB9pH4",
     "522b80b6b5a146d42df080a35f4acc303e0b0f2cf7649bac46ab301c6795aec3"),
    ("cisco-sa-asaftd-websrvs-dos-X8gNucD2",
     "20102a0b8e97a355f8623e3a674af35b82f623f41b54d958d410b0845d1e5aca"),
    ("cisco-sa-asaftd-dap-dos-bhEkP7n",
     "070635bfb4f94d0afd985e9beda4986c36c3c28ff9975918c30ac81236af1a7a"),
    ("cisco-sa-asa-vpn-nyH3fhp",
     "0ba6613b26645e3e4e88312b55fee0c25dd86af5f7eb61a7d5d57a5f2bac12f0"),
    ("cisco-sa-asaftd-acl-bypass-VvnLNKqf",
     "014ba6240e64b3bcc57dac49d6e4956f4bdff796752fac809ee5d16ef3e2b1bd"),
    ("cisco-sa-asaftd-persist-lce-vU3ekMJ3",
     "4d0a09c8b3f3961f7b3a6a38c47391aab92043b7984278cebad4d55ab1c577fc"),
    ("cisco-sa-asa-vpn-cZf8gT",
     "112fdd977add1718ee5442b658a8bb372c86c6c89fb19d768ae07ed48d142575"),
})
REVIEWED_ASA_POSITIVES = REVIEWED_CLOSED_ASA_POSITIVES | frozenset({
    ("cisco-sa-http-code-exec-WmfP3h3O",
     "7baa614af59df7faa4b78c7c6d14046683bfddbcc961ba3e4a730f48f1e95676"),
    ("cisco-sa-multiprod-ikev2-dos-gPctUqv2",
     "e7b0a5eacbef3e050fb83a6a4bc9e67f50628b99fa75553408403f3cd9c6c1af"),
    ("cisco-sa-asaftd-bf-dos-vDZhLqrW",
     "2ece5bb2612ad104017f9a95e1318fef7a3d773d67089f926c407c7c2fea434d"),
})
REVIEWED_FIREWALL_REVISIONS = FIREWALL_DEMO_REVISIONS | {
    ("cisco-sa-ftd-tls1.3-dos-dLxwFWgF",
     "240b54229c641729ee49e78c4d843c954b866979dcdd76329e3b003239944478"),
    ("cisco-sa-ftd-snort3ssl-FBEKYXpH",
     "e646413b82517a56803e3ba81e3f53f1d77da6d6aa47c1613ab8140fe1852f5e"),
    ("cisco-sa-ftd-snort2-ssldos-Mw7WYX9c",
     "58038ca278291a5fe18f76b174780129d04a7a126145001d098d95389346c63e"),
    ("cisco-sa-asa-ftd-ios-dos-DOESHWHy",
     "455d20a68689e070edf3e39121200602ddcbc3dd3743d74799ea8429624da452"),
    ("cisco-sa-asaftd-tunnel-dos-s6mgkb75",
     "6880c8e02caa95f3eefc1ff062862e2a7ae4342c9fde85731c7f3d9c7a87c74e"),
    ("cisco-sa-ftd-snort3-vbavuls-96UcVVed",
     "f9258d69b71939e7921f76905f0ccd7801816617fa6c495f3c5c3c1917f4880f"),
    ("cisco-sa-asaftd-ac-acl-bypass-bwd7q6Gb",
     "582f77c43880d9615084469761a65258ba4fec1b16b7ecb3361cda19994fb194"),
    ("cisco-sa-asaftd-webvpn-xss-uwjc4HR",
     "4855d5361d9839c7c847e8db285b7a68a232830208b831ffa600bec619557865"),
    ("cisco-sa-asaftd-luainject-VescqgmS",
     "3b295d55565fb0dad8d6da5591c85c7a163f4ea3b3d04888b50e10246f7477a0"),
    ("cisco-sa-asa-ssh-keybypass-cr5xPUSf",
     "9351a3b4f3f6391fed9e843cb38c488968a58779e32c6e88bddcda636880a0af"),
    ("cisco-sa-ftd-tcp-dos-rHfqnwRg",
     "0f5ce68abbf2a743194367a136d53969a90c780f7e36075f9d9dcb2319d9a120"),
    ("cisco-sa-asaftd-ospf-ZH8PhbSW",
     "6241fc6c10bc21c82dff2859c15cd4fd2614ba8ced1a3513f9cc24bf07d6bacb"),
    ("cisco-sa-ftd-snort-bypass-rLggKzVF",
     "530fd15635402c425094844a67c8dac281a402b64c828274fd43df062d9fbe2f"),
    ("cisco-sa-asaftd-dhcp-qj7nGs4N",
     "09dafebfaab09db436f664dec73b8d42831d1d4b2237c9a09cffb015108b150a"),
    ("cisco-sa-asaftd-cmdinj-VEhFeZQ3",
     "f717e8247532c1b610c8860a091ce6e55b49c382f39643dac92fb77cfdf8175e"),
    # Cross-checked against Software Checker and exact archived CSAF revision.
    ("cisco-sa-asaftd-ikev2cert-dos-uWyc2xtv",
     "ed9dd270e25c0aba09c01388d03c4f14fbadc41b8aa634784fc7f5283ce7394b"),
    ("cisco-sa-asaftd-nat-dns-dos-bqhynHTM",
     "807ce3988b160089e70b163bc4a41c3b8facb846c6bfaa4ec5adc5ba74840a3f"),
    ("cisco-sa-asaftd-saml-LktTrwZP",
     "8dec036b94836436cd9272e249c2f12614bd971a5f7127c2d5362ad53663004b"),
    ("cisco-sa-asaftd-vpnwebs-dos-hjBhmBsX",
     "e45e0ff084c4687b98c649a19836c98d8fb8952a9c52b84c43b31f8384e1b36a"),
    # Additional exact dual-platform captures reviewed against Cisco Software Checker.
    ("cisco-sa-asa-buffer-overflow-PyRUhWBC",
     "aac10c3cb82d11df3fda1ebc1dca07c140507d876c96cfad2952a3e3cbbc4bb9"),
    ("cisco-sa-asa-ftd-acl-bypass-mtPze9Yh",
     "8441a96ed681fde1e73af3bbd7188d685021e6f1bec57f09cc8f2203938e5045"),
    ("cisco-sa-asaftd-aclbypass-dos-CVxVRSvQ",
     "d47a82fb516ed3ba98f227114361a049fa1ca53171b24b13be3e55a4ac4a07ed"),
    ("cisco-sa-asaftd-cmd-inj-ZJV8Wysm",
     "81ee867759c0b690cd008fda3989cf6d8b910f990d554899ca13f1b7df2c099b"),
    ("cisco-sa-asaftd-desync-n5AVzEQw",
     "cb1f30a7d9668e83c1b90b8e280c0b8aad7e5dfca81e8079471bf2fd86287f57"),
    ("cisco-sa-asaftd-esp-dos-uv7yD8P5",
     "84e3f3e6bf15cf5e902e9c6284edc795969d89ad7ecc2da038b05700d1471d10"),
    ("cisco-sa-asaftd-http-file-hUyX2jL4",
     "340b2fea82ab99bf70f37a597b87651c537f962610588d23985f65919f393976"),
    ("cisco-sa-asaftd-ikev2-dos-eBueGdEG",
     "b680924990eb4862fe31332b88c454250c154b98c71e5ade6a014f10d5aefc5a"),
    ("cisco-sa-asaftd-vpn-dos-SpOFF2Re",
     "0ebf666d9c51b5e3c7f3788116b8796d7d5b99259144df517aada069af3b2773"),
    ("cisco-sa-asaftd-vpn-dos-mfPekA6e",
     "2484e246ccfe363a078d675df145a1d59c39672429deb10a56fb0c42b2d15de1"),
    ("cisco-sa-asaftd-vpn-m9sx6MbC",
     "43d63c58a3ba6d6aee9adabe1a2ce0e1fd3d2b2d317cf26e8e8a9fecbba9ede7"),
    ("cisco-sa-asaftd-webvpn-YROOTUW",
     "7862fcaec139f85bbe3fb5e8e236e4e9a95ea18e6ab1bb8f049d2c52573e3624"),
    ("cisco-sa-asaftd-webvpn-z5xP8EUB",
     "ca052083bf3e167098457cfdd7129322911fb49c84379480d9ca59c8d7fe726a"),
    ("cisco-sa-asaftdvirtual-dos-MuenGnYR",
     "7a27bd91ca800a30c093f9c29b5c95e373e0ca238773a1ef626b632c13df268b"),
    # Verified individually against the matching Software Checker platform.
    ("cisco-sa-asa-scpcxt-filecpy-rgeP73nE",
     "f9c11f902e29285669b86fab2e302b52e2f6188d775b96b13e2e412c0c5a89b4"),
    ("cisco-sa-asa-tls-CWY6zXB",
     "fb3699836cf8dedc2d582840674d6dd1bbd9d601113038691ee7f9aff27c35a3"),
    ("cisco-sa-asa-vpn-4gYEWMKg",
     "9616e2e75ed416dfd29df6f8673ff28c7274d895312756afa9be0d7407f4b271"),
    ("cisco-sa-asaftd-nsgacl-bypass-77XnEAsL",
     "0dce059ea1b7d1c33acd1dc8da09beb79609f785b2341a1c26e1f3c3934822c9"),
    ("cisco-sa-asaftd-xss-yjj7ZjVq",
     "d9765399008704b23efa268e5bc8109968e17b7a79d3fdccbfac156cd3798eeb"),
    ("cisco-sa-fp2k-IPsec-dos-tjwgdZCO",
     "a064012d7628ed2495bcba6e431fb0e8af7893a224410c5b1bf603a9f20356c9"),
    ("cisco-sa-ftd-dnd-dos-bpEcg7B7",
     "68e390cc99970f74e4cf9b3f274218e16688bb0d962cba61238df0520bf9ecbc"),
    ("cisco-sa-ftd-dos-SvKhtjgt",
     "a1cd24bebd7fbcf96467d113d2876b205641ffcdd1f6d30bdab4fb99c137fc0d"),
    ("cisco-sa-ftd2100-snort-dos-M9HuMt75",
     "decfa16798055b189b72aaeec9f83fe3923deb145bb270c3040ccec76c5e0bd0"),
    ("cisco-sa-asa-ftd-ios-dos-kPEpQGGK",
     "687f1472fa1da75b4785edf975fd2a66a2e620c09c0fda62c744dd9fe3711ce9"),
}
FIREWALL_DEMO_PATHS = tuple(f"2026/{advisory_id.lower()}.json"
                            for advisory_id, _ in sorted(FIREWALL_DEMO_REVISIONS))


def firewall_hardware(product: str, model: str | None) -> str | None:
    """Resolve only documented model identities, keeping virtual software separate."""
    if product not in FIREWALL_PRODUCTS:
        return None
    if asa_5500x_final_train(model) is not None:
        return ASA_5500X_SERIES if product == "asa" else None
    key = (model or "").strip().upper()
    if key in VIRTUAL_SOFTWARE and VIRTUAL_SOFTWARE[key] != product:
        return None
    return HARDWARE_SERIES.get(FIREPOWER_CHASSIS_PIDS.get(key, key))


def canonical_firewall_release(product: str, version: str) -> str | None:
    """Compare exact installed releases without discarding interim or build digits."""
    if product not in FIREWALL_PRODUCTS:
        return None
    # Both reviewed ASA and FTD CSAF trees contain exact four-component releases.
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", version):
        return version
    if product != "asa":
        return None
    # ASA CLI maintenance/interim notation; preserve all numeric components.
    # Do not accept trailing text, images, multiple builds or wildcard releases.
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\(([0-9]+)\)([0-9]+)?", version)
    if match is None:
        return None
    return ".".join(part for part in match.groups() if part is not None)


def firewall_release(product: str, version: str) -> bool:
    return canonical_firewall_release(product, version) is not None


@dataclass(frozen=True)
class InstalledOn:
    family: str
    version: str
    hardware: str
    software_id: str
    hardware_id: str
    pointer: str


def firewall_relationships(tree: object) -> dict[str, InstalledOn]:
    """Resolve opaque relationship IDs only through uniquely identified Cisco tree leaves."""
    if not isinstance(tree, dict) or not isinstance(relationships := tree.get("relationships"), list):
        return {}
    branches = tree.get("branches")
    if not isinstance(branches, list) or len(relationships) > 10_000:
        return {}
    nodes: list[tuple[Any, tuple[tuple[str, str], ...]]] = [(node, ()) for node in branches]
    leaves: dict[str, tuple[tuple[str, str], ...]] = {}
    counts: Counter[str] = Counter()
    families = set(FIREWALL_PRODUCTS.values())
    seen = 0
    while nodes:
        node, parents = nodes.pop()
        seen += 1
        if seen > 10_000 or len(parents) > 8 or not isinstance(node, dict):
            return {}
        category, label = node.get("category"), node.get("name")
        if not isinstance(category, str) or not isinstance(label, str):
            return {}
        path = (*parents, (category, label))
        children = node.get("branches", [])
        if not isinstance(children, list):
            return {}
        nodes.extend((child, path) for child in children)
        item = node.get("product")
        if isinstance(item, dict) and isinstance(product_id := item.get("product_id"), str):
            counts[product_id] += 1
            if not children and label == item.get("name"):
                leaves[product_id] = path
    full_products = tree.get("full_product_names", [])
    if not isinstance(full_products, list):
        return {}
    for item in full_products:
        if isinstance(item, dict) and isinstance(product_id := item.get("product_id"), str):
            counts[product_id] += 1
    for relation in relationships:
        if isinstance(relation, dict) and isinstance(name := relation.get("full_product_name"), dict):
            if isinstance(product_id := name.get("product_id"), str):
                counts[product_id] += 1
    resolved = {}
    for index, relation in enumerate(relationships):
        if not isinstance(relation, dict) or relation.get("category") != "installed_on":
            continue
        name = relation.get("full_product_name")
        relationship_id = name.get("product_id") if isinstance(name, dict) else None
        software_id = relation.get("product_reference")
        hardware_id = relation.get("relates_to_product_reference")
        if not (isinstance(relationship_id, str) and isinstance(software_id, str)
                and isinstance(hardware_id, str)):
            continue
        if not all(pid and counts[pid] == 1 for pid in (relationship_id, software_id, hardware_id)):
            continue
        software, hardware = leaves.get(software_id, ()), leaves.get(hardware_id, ())
        if not (len(software) == 4 and len(hardware) == 2
                and software[0] == hardware[0] == ("vendor", "Cisco")
                and software[1][0] == "product_family" and software[1][1] in families
                and software[2] == ("product_version", ".".join(software[3][1].split(".")[:2]))
                and software[3][0] == "service_pack" and hardware[1][0] == "product_name"):
            continue
        resolved[relationship_id] = InstalledOn(
            software[1][1], software[3][1], hardware[1][1], software_id, hardware_id,
            f"/product_tree/relationships/{index}",
        )
    return resolved
