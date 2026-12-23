"""Pack only the synthetic 9451 snapshot and its public advisory references."""
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import date
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlparse
from xml.etree import ElementTree

# Fictional display labels for the 9454 fixture only. Do not copy real customer names.
STEMS = [
    ("Tallviks", "tal"), ("Kopparvikens", "kop"), ("Älvhedens", "alv"),
    ("Björknäs", "bjo"), ("Juniholms", "jun"), ("Silverhedens", "sil"),
    ("Sälvikens", "sal"), ("Fjällängens", "fja"), ("Gläntviks", "gla"),
    ("Rönnholms", "ron"), ("Furudals", "fur"), ("Sundbackas", "sun"),
    ("Vassuddens", "vas"), ("Lindgrunds", "lin"), ("Blåhamns", "bla"),
    ("Myrvikens", "myr"), ("Lärköns", "lar"), ("Rävuddens", "rav"),
    ("Malmhedens", "mal"), ("Granrevets", "gra"), ("Ekstrandens", "eks"),
    ("Vinterhamns", "vin"), ("Hjortronviks", "hjo"), ("Skifferholms", "ski"),
    ("Sjögläntans", "sjo"),
]
SECTORS = [
    ("Energi", "ene", "Driftcentral"),
    ("Logistik", "log", "Terminal"),
    ("Vård", "var", "Huvudkontor"),
    ("Fastigheter", "fas", "Regionkontor"),
    ("Verkstad", "ver", "Fabrik"),
    ("Digital", "dig", "Datacenter"),
]
ROLES = {
    "fortios": "fw", "asa": "fw", "ftd": "fw", "meraki_mx": "fw", "meraki_z": "gw",
    "fortiswitch": "sw", "ios_xe": "sw", "ios": "rt",
    "fortianalyzer": "log", "fortimanager": "mgr", "fortiauthenticator": "auth",
    "fortimail": "mail",
}


def display_labels(customer_id, hostname, product):
    number = int(customer_id.rsplit("-", 1)[1]) - 1
    cycle, place = divmod(number, len(STEMS))
    town, code = STEMS[place]
    sector, short, site = SECTORS[(cycle + place) % len(SECTORS)]
    sequence = hostname.split("-")[-1].split(".")[0]
    return f"{code}-{short}-{ROLES.get(product, 'dev')}{sequence}.example", f"{town} {sector}", site


def severity_from_base(score):
    # FIRST CVSS v3 qualitative bands, applied only to the vendor base score.
    if not re.fullmatch(r"(?:[0-9](?:\.[0-9])?|10(?:\.0)?)", str(score)):
        return None
    value = Decimal(str(score))
    if value == 0:
        return None  # The prototype has no None category; don't mislabel as Low.
    return ("Critical" if value >= 9 else "High" if value >= 7 else
            "Medium" if value >= 4 else "Low")


def archived_severity(advisory, paths):
    fmt = advisory["source_format"]
    for path in paths.get((fmt, advisory["sha256"]), []):
        if not 0 < path.stat().st_size <= 16_000_000:
            continue
        if path.parent.name.casefold() != advisory["advisory_id"].casefold():
            continue
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != advisory["sha256"]:
            continue
        if fmt == "cisco":
            side = path.with_suffix(".sha512")
            if not side.is_file() or side.stat().st_size > 1000:
                continue
            checksum = hashlib.sha512(raw).hexdigest() + "  " + path.parent.name + ".json"
            if side.read_bytes().strip().lower() != checksum.encode().lower():
                continue
        if fmt == "cvrf":
            if b"\x00" in raw or re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.I):
                continue
            doc = ElementTree.fromstring(raw)
            scores = [
                item.findtext("BaseScoreV3") for item in doc.findall(".//ScoreSetV3")
                if (item.findtext("VectorV3") or "").startswith(("CVSS:3.0/", "CVSS:3.1/"))
            ]
        else:
            doc = json.loads(raw)
            identity = doc.get("document", {}).get("tracking", {}).get("id", "")
            if identity.casefold() != advisory["advisory_id"].casefold():
                continue
            scores = [
                cvss.get("baseScore") for entry in doc.get("vulnerabilities", [])
                for score in entry.get("scores", []) for cvss in [score.get("cvss_v3")]
                if isinstance(cvss, dict) and cvss.get("version") in {"3.0", "3.1"}
                and (label := severity_from_base(cvss.get("baseScore")))
                and cvss.get("baseSeverity") in {None, label.upper()}
            ]
        ranks = ["Low", "Medium", "High", "Critical"]
        levels = [level for score in scores if (level := severity_from_base(score))]
        return max(levels, key=ranks.index, default=None)
    return None


assert len(sys.argv) >= 3, "Pass the frozen snapshot and the public source archive directories"
archives = {}
for root in map(Path, sys.argv[2:]):
    for fmt, pattern in (("csaf", "*/*.json"), ("cisco", "*/*/*.json"), ("cvrf", "*/*.xml")):
        for path in sorted((root / fmt).glob(pattern)):
            if re.fullmatch(r"[a-f0-9]{64}", path.stem):
                archives.setdefault((fmt, path.stem), []).append(path)


data = json.loads(Path(sys.argv[1]).read_bytes())
assert data["schema_version"] == 1 and data["synthetic_inventory"] is True
customers = {c["id"]: c for c in data["customers"]}
sites = {s["id"]: s for s in data["sites"]}
assets = []
index = {}
for asset in data["assets"]:
    c = customers[asset["customer_id"]]
    site = sites[asset["site_id"]]
    assert asset["synthetic"] is True
    assert re.fullmatch(r"lab-[0-9]{3}-[0-9]{2}\.example", asset["hostname"])
    assert re.fullmatch(r"lab-customer-[0-9]{3}", c["id"])
    assert re.fullmatch(r"Synthetic Customer [0-9]{3}", c["name"])
    assert site["customer_id"] == c["id"] and site["name"] == "DC"
    assert asset["team"] == c["team"] and c["team"] in {"East", "West", "SMB"}
    index[asset["id"]] = len(assets)
    hostname, customer_name, site_name = display_labels(c["id"], asset["hostname"], asset["product"])
    assets.append([asset["id"], hostname, c["id"], customer_name, site_name,
                   c["team"], asset["vendor"], asset["product"], asset["version"], asset["model"]])

def display_date(value):
    stamp = value[:10] if isinstance(value, str) else ''
    try:
        return date.fromisoformat(stamp).isoformat()
    except ValueError:
        return None


def synthetic_fixture_title(vendor, products, aid, cves):
    """Use independent demo labels, not copied vendor advisory headlines."""
    if {"CVE-2025-20251", "CVE-2026-20039"}.intersection(cves):
        return ("Cisco Secure Firewall Adaptive Security Appliance and Secure Firewall Threat Defense "
                "Software Synthetic Request Validation Vulnerability")
    if vendor == "cisco":
        names = {"asa": "Secure Firewall Adaptive Security Appliance Software",
                 "ftd": "Secure Firewall Threat Defense Software", "ios": "IOS Software",
                 "ios_xe": "IOS XE Software", "meraki_mx": "Meraki MX", "meraki_z": "Meraki Z"}
        label = " and ".join(names.get(x, x.upper()) for x in products[:3]) or "network software"
        return f"Cisco {label} Synthetic Review {aid.split(':')[-1]} Vulnerability"
    return f"Fortinet Synthetic Advisory {aid.split(':')[-1]}"


advisories = {}
for advisory in data["advisories"]:
    source = urlparse(advisory["source_url"])
    assert source.scheme == "https"
    assert source.netloc in {"www.cisco.com", "filestore.fortinet.com", "fortiguard.fortinet.com"}
    assert re.fullmatch(r"[a-zA-Z0-9:_.-]+", advisory["id"])
    cves = advisory["cves"]
    assert all(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve) for cve in cves)
    advisories[advisory["id"]] = [
        advisory["id"], synthetic_fixture_title(advisory["vendor"], advisory["source_products"] or [],
                                               advisory["id"], cves),
        advisory["vendor"], advisory["source_url"],
        advisory["sha256"], advisory["kev_cves"], advisory["source_products"] or [], [], cves,
        archived_severity(advisory, archives),
        display_date(advisory["published_at"]), display_date(advisory["updated_at"]),
    ]

seen = set()
for finding in data["findings"]:
    a = advisories[finding["advisory_id"]]
    key = (a[0], finding["asset_id"])
    state = {"AFFECTED": 0, "UNKNOWN": 1, "NOT_AFFECTED": 2}[finding["software_applicability"]]
    kev = bool(finding["matched_kev_cves"])
    assert key not in seen and finding["revision_sha256"] == a[4] and (not kev or state == 0)
    seen.add(key)
    a[7].append([index[finding["asset_id"]], state, kev])

assert len(index) == len(assets) == 228 and len(customers) == 150
assert len({asset[1] for asset in assets}) == len(assets)
assert len({asset[3] for asset in assets}) == len(customers)
assert len(advisories) == 318 and len(seen) == 10512
bundle = dict(assets=assets, advisories=list(advisories.values()),
              kevDate=data["summary"]["latest_kev_snapshot"])
Path(__file__).with_name("archive-fixture.json").write_text(
    json.dumps(bundle, ensure_ascii=False, separators=(",", ":")) + "\n")

print(Counter(a[9] or "Unscored" for a in advisories.values()))
