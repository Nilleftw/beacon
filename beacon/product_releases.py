"""Public Fortinet release metadata; not compatibility or vulnerability evidence."""
import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin

import httpx

from beacon.fortios_releases import ROOT, Document, Release, numeric, releases
from beacon.fortios_sync import configured_directory


@dataclass(frozen=True)
class Product:
    name: str
    slug: str
    notes: str
    models: str | None = None
    model_prefix: str | None = None
    vendor: str = "Fortinet"


PRODUCTS = {
    "fortiswitch": Product("FortiSwitchOS", "fortiswitch", "fortiswitchos-release-notes", model_prefix="FS"),
    "fortiap": Product("FortiAP", "fortiap", "fortiap-release-notes", model_prefix="FAP"),
    "fortiap-w2": Product("FortiAP-W2", "fortiap", "fortiap-w2-release-notes", model_prefix="FAP"),
    "fortimanager": Product(
        "FortiManager", "fortimanager", "release-notes", "676521/supported-models", "FMG",
    ),
    "fortianalyzer": Product(
        "FortiAnalyzer", "fortianalyzer", "release-notes", "33468/supported-models", "FAZ",
    ),
    "fortimail": Product("FortiMail", "fortimail", "release-notes", model_prefix="FML"),
    "fortiproxy": Product("FortiProxy", "fortiproxy", "release-notes",
                           "587449/product-integration-and-support", "FPX"),
    "fortiweb": Product("FortiWeb", "fortiweb", "release-notes",
                         "756870/product-integration-and-support", "FWB"),
    "fortiadc": Product("FortiADC", "fortiadc", "release-notes",
                       "583910/hardware-vm-cloud-platform-and-browser-support", "FAD"),
    "fortipam": Product("FortiPAM", "fortipam", "release-notes",
                       "572890/hardware-support", "FPA"),
    "fortideceptor": Product("FortiDeceptor", "fortideceptor", "release-notes",
                            "135225/compatibility-and-support", "FDC"),
    "forticlient-ems": Product("FortiClient EMS", "forticlient", "ems-release-notes"),
    "fortiauthenticator": Product(
        "FortiAuthenticator", "fortiauthenticator", "release-notes", "672076/hardware-and-vm-support", "FAC",
    ),
    "cisco-asa": Product("Cisco ASA", "asa", "", vendor="Cisco"),
    "cisco-ftd": Product("Cisco FTD", "ftd", "", vendor="Cisco"),
    "cisco-ise": Product("Cisco ISE", "ise", "", vendor="Cisco"),
    "cisco-ios": Product("Cisco IOS", "ios", "", vendor="Cisco"),
    "cisco-iosxe": Product("Cisco IOS XE", "iosxe", "", vendor="Cisco"),
    "cisco-meraki-mx": Product("Meraki MX", "meraki-mx", "", vendor="Cisco"),
    "cisco-meraki-z": Product("Meraki Z", "meraki-z", "", vendor="Cisco"),
    "cisco-meraki-mr": Product("Meraki MR", "meraki-mr", "", vendor="Cisco"),
    "cisco-meraki-ms": Product("Meraki MS", "meraki-ms", "", vendor="Cisco"),
}

LAN_PRODUCTS = {"fortiswitch", "fortiap", "fortiap-w2"}
APPLIANCE_PRODUCTS = {"fortimail", "fortiproxy", "fortiweb", "fortiadc", "fortipam", "fortideceptor"}
# Exact plain build spellings emitted by the picker or imported in equivalent
# dotted form. Do not normalize leading build zeroes, F/M tags, or suffixes.
APPLIANCE_OBSERVED = re.compile(r"v?(\d{1,2}\.\d{1,2}\.\d{1,3})(?:-build|\.)(\d{3,4})")

BRANCH = r"[0-9]{1,2}\.[0-9]{1,2}"
VERSION = BRANCH + r"\.[0-9]{1,3}"


def directories() -> dict[str, Path]:
    root = configured_directory()
    return {key: root / key for key in PRODUCTS} if root is not None else {}


class ProductDocument(Document):
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "li":
            self.tag, self.parts = tag, []
        else:
            super().handle_starttag(tag, attrs)


class ApplianceDocument(ProductDocument):
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"h4", "h5", "h6"}:
            self.tag, self.parts = tag, []
        else:
            super().handle_starttag(tag, attrs)


def fetch(client: httpx.Client, path: str, suffix: str | None = None, *,
          document: type[Document] = ProductDocument) -> tuple[Document, str]:
    url = ROOT + path
    target = url
    for _ in range(3):
        with client.stream("GET", target, headers={"Accept-Encoding": "identity"}) as response:
            if response.is_redirect:
                target = urljoin(target, response.headers.get("location", ""))
                if not suffix or not re.fullmatch(re.escape(url) + suffix, target):
                    raise ValueError("Unexpected documentation redirect")
                continue
            if (response.status_code != 200
                    or response.headers.get("content-encoding", "identity") != "identity"
                    or not response.headers.get("content-type", "").startswith("text/html")):
                raise ValueError("Unexpected documentation response")
            data = bytearray()
            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > 2_000_000:
                    raise ValueError("Oversized documentation page")
                data.extend(chunk)
            return document(data.decode()), target
    raise ValueError("Too many documentation redirects")


def discover(client: httpx.Client, product: Product) -> list[str]:
    path = f"/product/{product.slug}"
    page, _ = fetch(client, path, "/" + BRANCH)
    branches = {
        matched[1] for link in page.links
        if (matched := re.fullmatch(rf"{re.escape(path)}/({BRANCH})", link))
    }
    version_link = re.compile(rf"/document/{product.slug}/({VERSION})/{product.notes}")
    versions = {matched[1] for link in page.links if (matched := version_link.fullmatch(link))}
    for branch in sorted(branches - {"1.0"}, key=numeric, reverse=True)[:5]:
        if any(version.startswith(branch + ".") for version in versions):
            continue
        try:
            branch_page, _ = fetch(client, f"{path}/{branch}")
        except (ValueError, httpx.HTTPError):
            continue
        versions.update(matched[1] for link in branch_page.links
                        if (matched := version_link.fullmatch(link)) and matched[1].startswith(branch + "."))
    if not versions:
        raise ValueError("No explicitly published release links")
    by_branch: dict[str, list[str]] = {}
    for version in versions:
        by_branch.setdefault(version.rsplit(".", 1)[0], []).append(version)
    return [
        version
        for branch in sorted(by_branch, key=numeric, reverse=True)
        for version in sorted(by_branch[branch], key=numeric, reverse=True)[:16]
    ]


def build_from_note(page: Document, product: Product, version: str) -> str:
    name, v = re.escape(product.name), re.escape(version)
    builds = {
        matched[1] for tag, text in page.blocks
        if tag == "p" and (matched := re.fullmatch(
            rf"This document provides .{{1,320}}?{name} (?:version )?{v},? "
            r"build ([0-9]{4})(?:\.[FM])?[.:]?",
            text, re.I,
        ))
    }
    if len(builds) != 1:
        raise ValueError("Missing or conflicting release build")
    return builds.pop()


def lan_groups(page: Document, product: Product, version: str, build: str) -> dict[str, set[str]]:
    """Only exact SKU cells under a version/build-specific supported models heading."""
    switch = product.name == "FortiSwitchOS"
    sku = re.compile(r"(?:FSR?|FAP)-[A-Z0-9]+(?:-[A-Z0-9]+)*")
    anchor = (f"{product.name} {version} supports the following models:" if switch else
              f"{product.name} version {version}, build {build} supports the following models:")
    if page.blocks.count(("h2", "Supported models")) != 1 or page.blocks.count(("p", anchor)) != 1:
        raise ValueError("Missing or ambiguous exact supported models section")
    start = page.blocks.index(("p", anchor)) + 1
    if any("special branch" in text.lower() for tag, text in page.blocks[start:] if tag in {"h2", "h3"}):
        raise ValueError("Unrecognized separate special branch table")
    groups: dict[str, set[str]] = {build: set()}
    seen: set[str] = set()
    pending = False
    for tag, text in page.blocks[start:]:
        if tag in {"h1", "h2", "h3"} or (tag == "p" and text.startswith("©")):
            break
        if tag == "p" and not switch and re.fullmatch(r"(?:Wi-Fi [4567](?:E)? )?Models", text):
            continue
        if tag != "td":
            if pending or (tag == "p" and text):
                raise ValueError("Unrecognized supported model qualification")
            continue
        if switch and (text == "FortiSwitch-SASE"
                       or re.fullmatch(r"FortiSwitch (?:[1-9]xx[x]?|Rugged)", text)):
            if pending:
                raise ValueError("Incomplete FortiSwitch model row")
            pending = True
            continue
        if not switch and (not text or text == (
                "FortiAP-W2 models do not have the unified threat management (UTM) functionality.")):
            continue
        if switch and not pending:
            raise ValueError("Unrecognized FortiSwitch table row")
        for item in text.split(","):
            m = re.fullmatch(r"([A-Za-z0-9-]+)(?: \(build ([0-9]{4})\))?", item.strip())
            if not m or not sku.fullmatch(m[1].upper()):
                raise ValueError("Unknown model or special build qualification")
            model, revision = m[1].upper(), m[2] or build
            if model in seen or model.startswith("FAP-") == switch:
                raise ValueError("Duplicate or unrelated model identity")
            seen.add(model)
            groups.setdefault(revision, set()).add(model)
        pending = False
    if pending or not groups[build]:
        raise ValueError("Incomplete standard release model list")
    return groups


def model_groups(page: Document, product: Product, version: str, build: str) -> dict[str, set[str]]:
    # Only the vendor's explicit appliance list, never the separate
    # list of managed devices, upgrade prerequisites or products in footnotes.
    if product.model_prefix == "FAC":
        return {build: authenticator_models(page, version)}
    version_header = re.compile(
        rf"{re.escape(product.name)} (?:version )?{re.escape(version)} supports the following models[.:]",
        re.I,
    )
    sku = re.compile(rf"{product.model_prefix}-[A-Z0-9]+(?:-[A-Z0-9]+)*")
    groups: dict[str, set[str]] = {build: set()}
    section = ""
    pending: str | None = None
    special_seen = False
    family = product.name
    for tag, text in page.blocks:
        if tag == "p" and version_header.fullmatch(text):
            section = "standard"
        elif tag in {"h2", "h3"}:
            if pending is not None:
                raise ValueError("Incomplete special build entry")
            if text == "Special branch supported models" and groups[build]:
                section = "special"
                special_seen = True
            elif section and "special branch" in text.lower():
                raise ValueError("Unknown special branch heading")
            else:
                section = ""
        elif tag == "td" and section:
            if section == "standard":
                if pending in {family, family + " VM"}:
                    text = re.sub(r"\([^()]*\)", "", text.upper()).replace("_", "-")
                    parts = text.replace(" AND ", " ").replace(",", " ").replace(".", " ").split()
                    if parts and all(sku.fullmatch(part) for part in parts):
                        groups[build].update(parts)
                    pending = None
                elif text in {family, family + " VM"}:
                    pending = text
            elif pending is None and sku.fullmatch(text):
                pending = text
            elif pending is not None:
                match = re.fullmatch(r"is released on build ([0-9]{4})\.?", text, re.I)
                already_assigned = any(pending in models for key, models in groups.items() if key != build)
                if not match or match[1] == build or already_assigned:
                    raise ValueError("Conflicting special build")
                groups.setdefault(match[1], set()).add(pending)
                pending = None
    if pending is not None or not groups[build] or (special_seen and len(groups) < 2):
        raise ValueError("No model-scoped release evidence")
    groups[build].difference_update(*(values for key, values in groups.items() if key != build))
    if not groups[build]:
        raise ValueError("No remaining standard models")
    return groups


def authenticator_models(page: Document, version: str) -> set[str]:
    anchor = f"FortiAuthenticator {version} supports:"
    rows: set[str] = set()
    started = False
    for tag, text in page.blocks:
        if tag == "p" and text == anchor:
            if started:
                raise ValueError("Duplicate FortiAuthenticator model list")
            started = True
        elif started and tag == "li":
            if match := re.fullmatch(r"FortiAuthenticator ([0-9]{3,4}[A-Z])", text):
                rows.add("FAC-" + match[1])
            elif re.fullmatch(r"FortiAuthenticator VM(?: ?See Virtualization software support\.)?", text):
                rows.add("FAC-VM")
            else:
                break
        elif started and tag in {"p", "h2", "h3"}:
            break
    if not rows:
        raise ValueError("No explicitly listed FortiAuthenticator models")
    return rows


def _exact_list(items: list[str], pattern: str, prefix: str = "") -> set[str]:
    if not items or any(not re.fullmatch(pattern, item) for item in items):
        raise ValueError("Missing or unrecognized exact appliance model")
    result = {prefix + item for item in items}
    if len(result) != len(items):
        raise ValueError("Duplicate appliance model")
    return result


def _unique_block(page: Document, tag: str, label: str) -> int:
    matches = [i for i, block in enumerate(page.blocks) if block == (tag, label)]
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous source section")
    return matches[0]


def fortimail_metadata(page: Document, version: str) -> tuple[str, set[str]]:
    """The appliance row is exact; VM hypervisor compatibility is not a VM SKU list."""
    titles = [text for tag, text in page.blocks if tag == "title"]
    if len(titles) != 1 or not re.fullmatch(
        r"Introduction and supported models \| FortiMail(?: Appliance and VM)? "
        + re.escape(version) + r" \| Fortinet Document Library", titles[0], re.I,
    ):
        raise ValueError("Missing or mismatched FortiMail document identity")
    builds = [m[1] for tag, text in page.blocks if tag == "p" and (m := re.fullmatch(
        r"This document provides .{1,320}? in FortiMail " + re.escape(version)
        + r"(?:(?: mature| feature) release)?, build ([0-9]{3,4})\.", text))]
    if len(builds) != 1:
        raise ValueError("Missing or conflicting FortiMail build")
    start = _unique_block(page, "h2", "Supported models")
    if len(page.blocks) <= start + 3 or page.blocks[start + 1] != ("td", "FortiMail") or (
        page.blocks[start + 2][0] != "td" or page.blocks[start + 3] != ("td", "FortiMail VM")
    ):
        raise ValueError("Unrecognized FortiMail appliance table")
    models = _exact_list([part.strip() for part in page.blocks[start + 2][1].split(",")],
                         r"[0-9]{3,4}[A-Z](?:-[A-Z0-9]+)*", "FML-")
    # Do not let a later special branch or applicability qualification silently
    # convert a model into a standard-build match.
    for index, (tag, text) in enumerate(page.blocks[start + 4:]):
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            if "special" in text.lower():
                raise ValueError("Unrecognized special branch qualification")
            break
        if tag == "p" and text.startswith("©"):
            break
        if (tag, text) == ("p", ""):
            continue
        # 7.4.9 publishes the VM host list as a single marked-up table cell.
        if index == 0 and tag == "td" and text.startswith("VMware vSphere Hypervisor") and not re.search(
            r"\b(?:special|build|appliance|FortiMail)\b", text, re.I,
        ):
            continue
        if tag != "li" or re.search(r"\b(?:special|build|appliance|FortiMail)\b", text, re.I):
            raise ValueError("Unrecognized appliance-table qualification")
    return builds[0], models


def fortiproxy_metadata(page: Document, version: str) -> tuple[str, set[str]]:
    """Only the two explicitly named FortiProxy device rows, not integrated products."""
    _unique_block(page, "title", f"Product integration and support | FortiProxy {version} | "
                  "Fortinet Document Library")
    builds = [(i, m[1]) for i, (tag, text) in enumerate(page.blocks) if tag == "p" and (
        m := re.fullmatch(r"The following table lists product integration and support information for "
                          r"FortiProxy " + re.escape(version) + r" build ([0-9]{3,4}):", text))]
    if len(builds) != 1:
        raise ValueError("Missing or conflicting FortiProxy build")
    start, build = builds[0]
    if page.blocks[start + 1:start + 2] == [("p", "Type")]:
        start += 1
    if page.blocks[start + 1:start + 2] != [("td", "FortiProxy appliance")]:
        raise ValueError("Missing FortiProxy appliance row")
    vm = _unique_block(page, "td", "FortiProxy VM")
    end = _unique_block(page, "td", "Fortinet products")
    if not start + 1 < vm < end:
        raise ValueError("Unexpected FortiProxy model table order")
    hardware, virtual = page.blocks[start + 2:vm], page.blocks[vm + 1:end]
    if any(tag != "li" for tag, _ in hardware + virtual):
        raise ValueError("Unrecognized FortiProxy model qualification")
    physical_models = _exact_list([text for _, text in hardware], r"FPX-[0-9]{3,4}[A-Z](?:-[A-Z0-9]+)*")
    vm_models = _exact_list([text for _, text in virtual], r"FPX-[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*")
    return build, physical_models | vm_models


def fortiweb_models(page: Document, version: str) -> set[str]:
    """Release-specific hardware heading; hypervisor and cloud rows are not models."""
    _unique_block(page, "title", f"Product Integration and Support | FortiWeb {version} | "
                  "Fortinet Document Library")
    start = _unique_block(page, "h6", "Supported Hardware:")
    end = _unique_block(page, "h6", "Supported hypervisor versions:")
    if end <= start:
        raise ValueError("Unrecognized FortiWeb hardware section")
    series = ""
    models: set[str] = set()
    count = 0
    for tag, text in page.blocks[start + 1:end]:
        if tag == "p" and (m := re.fullmatch(r"([A-Z])-Series:", text)):
            if series and not count:
                raise ValueError("Empty FortiWeb hardware series")
            series, count = m[1], 0
            continue
        m = re.fullmatch(r"FortiWeb ([0-9]{3,4}" + re.escape(series) + r"(?:-[A-Z0-9]+)*)", text)
        if tag != "li" or not series or not m or "FWB-" + m[1] in models:
            raise ValueError("Unrecognized FortiWeb model qualification")
        models.add("FWB-" + m[1])
        count += 1
    if not models or not count:
        raise ValueError("No documented FortiWeb hardware model")
    return models


def extended_appliance_models(key: str, page: Document, version: str) -> set[str]:
    """Accept only the complete version-specific physical hardware section."""
    label = PRODUCTS[key].name
    headings = {
        "fortiadc": "Hardware, VM, cloud platform, and browser support",
        "fortipam": "Hardware support",
        "fortideceptor": "Compatibility and support",
    }
    _unique_block(page, "title", f"{headings[key]} | {label} {version} | Fortinet Document Library")
    if key == "fortiadc":
        start = _unique_block(page, "h6", "Supported Hardware:")
        end = _unique_block(page, "h6", "Supported hypervisor versions:")
        rows = page.blocks[start + 1:end]
        if rows and rows[-1] == ("p", "For more information on the supported hardware models, "
                                 "see FortiADC's Hardware Documents."):
            rows = rows[:-1]
        if not rows or any(tag != "li" for tag, _ in rows):
            raise ValueError("Unrecognized hardware list")
        return _exact_list([text.removeprefix(label + " ") if text.startswith(label + " ") else ""
                            for _, text in rows], r"[0-9]{3,4}[A-Z]", "FAD-")
    if key == "fortipam":
        start = _unique_block(page, "p", f"{label} {version} supports the following {label} hardware models:")
        hardware: list[str] = []
        for tag, text in page.blocks[start + 1:]:
            if tag == "p" and text.startswith("©"):
                break
            if (tag, text) == ("td", '[//]: # "[FortiPAM 100G]"'):
                # Literal disabled Markdown cell in the published 7.0.1 table.
                continue
            if tag != "td" or not text.startswith(label + " "):
                raise ValueError("Unrecognized FortiPAM hardware table")
            hardware.append(text.removeprefix(label + " "))
        else:
            raise ValueError("Incomplete FortiPAM hardware table")
        return _exact_list(hardware, r"[0-9]{3,4}[A-Z]", "FPA-")
    start = _unique_block(page, "p", f"{label} version {version} supports the following models:")
    end = _unique_block(page, "h2", "Product integration and support")
    rows = page.blocks[start + 1:end]
    if (len(rows) != 4 or rows[0] not in {("td", "FortiDeceptor harware"), ("td", "FortiDeceptor hardware")}
            or rows[1][0] != "td" or rows[2] != ("td", "FortiDeceptor VM")
            or rows[3][0] != "td" or not rows[3][1].startswith("FDCVME and FDCVMS. Deployable on ")):
        raise ValueError("Unrecognized FortiDeceptor model table")
    return _exact_list([part.strip() for part in rows[1][1].removesuffix(",").split(",")],
                       r"(?:FDC|FDR)-[0-9]{3,4}[A-Z]")


def extended_appliance_build(key: str, page: Document, version: str) -> str:
    product = PRODUCTS[key]
    heading = f"FortiPAM {version} release" if key == "fortipam" else "Introduction"
    _unique_block(page, "title", f"{heading} | {product.name} {version} | Fortinet Document Library")
    if key == "fortipam":
        return build_from_note(page, product, version)
    patterns = {
        "fortiadc": r"This Release Notes covers .{1,320}? of FortiADC™? version " + re.escape(version)
                    + r", Build ([0-9]{4})\.",
        "fortideceptor": r"These release notes provide information for FortiDeceptor version "
                         + re.escape(version) + r" build ([0-9]{4})\.",
    }
    builds = [m[1] for tag, text in page.blocks if tag == "p" and (m := re.fullmatch(patterns[key], text))]
    if len(builds) != 1:
        raise ValueError("Missing or conflicting exact build")
    return builds[0]


def appliance_metadata(client: httpx.Client, key: str, product: Product, version: str,
                       note: str, page: Document, source: str) -> tuple[str, set[str], str, str]:
    def reject_unresolved_special(document: Document) -> None:
        if any(tag in {"h1", "h2", "h3", "h4", "h5", "h6"} and re.search(
            r"special (?:branch|build)", text, re.I,
        ) for tag, text in document.blocks):
            raise ValueError("Unrecognized appliance special build section")

    reject_unresolved_special(page)
    if key == "fortimail":
        build, models = fortimail_metadata(page, version)
        return build, models, source, source
    detail = note + "/" + str(product.models)
    if detail not in page.links:
        raise ValueError("Missing published model-list link")
    model_page, model_source = fetch(client, detail, document=ApplianceDocument)
    reject_unresolved_special(model_page)
    if key == "fortiproxy":
        build, models = fortiproxy_metadata(model_page, version)
        return build, models, model_source, model_source
    if key != "fortiweb":
        return (extended_appliance_build(key, page, version),
                extended_appliance_models(key, model_page, version), source, model_source)
    build = build_from_note(page, product, version)
    return build, fortiweb_models(model_page, version), source, model_source


def read_catalog(directory: Path) -> list[Release]:
    return releases(directory / "releases.json")


def verified_appliance_build(product_key: str, raw: str, model: str | None) -> tuple[str, str, str] | None:
    """Use the retained exact source-backed appliance/build/SKU, not a catalog guess."""
    observed = APPLIANCE_OBSERVED.fullmatch(raw)
    if product_key not in APPLIANCE_PRODUCTS or not observed or not model:
        return None
    product = PRODUCTS[product_key]
    directory = directories().get(product_key)
    if not directory or not product.model_prefix:
        return None
    prefix = product.model_prefix + "-"
    sku = re.sub(r"^" + re.escape(product.name.upper()) + r"[ -]+", prefix,
                 model.strip().upper().replace("_", "-"))
    if product_key == "fortideceptor" and not re.fullmatch(r"(?:FDC|FDR)-[A-Z0-9-]+", model.strip().upper()):
        return None
    if re.fullmatch(r"[0-9][A-Z0-9-]*", sku):
        sku = prefix + sku
    explicit_prefix = r"(?:FDC|FDR)-" if product_key == "fortideceptor" else re.escape(prefix)
    if not re.fullmatch(explicit_prefix + r"[A-Z0-9]+(?:-[A-Z0-9]+)*", sku):
        return None
    version, build = observed.groups()
    note = ROOT + f"/document/{product.slug}/{version}/{product.notes}"
    try:
        rows = [row for row in read_catalog(directory) if row.get("version") == version
                and row.get("build") == build and row.get("kind") == "standard"]
        if len(rows) != 1 or not isinstance(rows[0].get("models"), list) or sku not in rows[0]["models"]:
            return None
        row = rows[0]
        source = row.get("source")
        compatibility = row.get("compatibility_source")
        if not isinstance(source, str) or not re.fullmatch(
            re.escape(note) + r"(?:/[0-9]+/[a-z0-9-]+/?)?", source,
        ):
            return None
        expected = note + "/" + product.models if product.models else source
        if compatibility == expected:
            return version, build, sku
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        # Unavailable or unreadable local evidence cannot make an observation verified.
        return None
    return None


def refresh(key: str, directory: Path, transport: httpx.BaseTransport | None = None) -> None:
    product = PRODUCTS[key]
    previous = read_catalog(directory)
    with httpx.Client(timeout=12, trust_env=False, transport=transport, follow_redirects=False) as client:
        if key.startswith("cisco-meraki-"):
            from beacon import meraki_releases

            current = meraki_releases.discover(client, key.removeprefix("cisco-meraki-"))
            # Historical family-version existence is retained. A revised
            # hardware restriction is never silently carried forward as a
            # current exact model/version pair.
            by_version = {str(r["version"]): r for r in current}
            for old_row in previous:
                if str(old_row["version"]) not in by_version:
                    historical = dict(old_row, models=[], kind="family")
                    historical.pop("compatibility_source", None)
                    by_version[str(old_row["version"])] = historical
            publish(directory, list(by_version.values()))
            return
        if key in {"cisco-ios", "cisco-iosxe"}:
            if key == "cisco-ios":
                from beacon import cisco_classic_releases

                current = cisco_classic_releases.discover(client)
            else:
                from beacon import cisco_iosxe_releases

                current = cisco_iosxe_releases.discover(client)

            index = {(str(row["platform"]), str(row["version"])): row for row in current}
            if len(index) != len(current) or not current:
                raise ValueError("Duplicate or missing IOS release identities")
            for retained in previous:
                key_ = str(retained.get("platform")), str(retained["version"])
                if key_ not in index or not set(retained["models"]) <= set(index[key_]["models"]):
                    raise ValueError("Previously documented IOS compatibility disappeared")
            publish(directory, current)
            return
        if key in {"cisco-asa", "cisco-ftd", "cisco-ise"}:
            from beacon import cisco_asa_releases, cisco_ftd_releases, cisco_ise_releases

            loader = {"cisco-asa": cisco_asa_releases.discover, "cisco-ftd": cisco_ftd_releases.discover,
                      "cisco-ise": cisco_ise_releases.discover}[key]
            current = loader(client)
            old = {(str(row["version"]), str(row["build"])): row for row in previous}
            old.update({(str(row["version"]), str(row["build"])): row for row in current})
            publish(directory, list(old.values()))
            return

        rows: dict[tuple[str, str, str], dict[str, str | list[str]]] = {
            (str(row["version"]), str(row["build"]), str(row["kind"])): row for row in previous
        }
        checked = 0
        for version in discover(client, product):
            note = f"/document/{product.slug}/{version}/{product.notes}"
            models: set[str] = set()
            model_source = ""
            try:
                document = ApplianceDocument if key in APPLIANCE_PRODUCTS else ProductDocument
                page, source = fetch(client, note, r"/[0-9]+/[a-z0-9-]+/?", document=document)
                if key in LAN_PRODUCTS:
                    introductions = [link for link in page.links if re.fullmatch(
                        re.escape(note) + r"/[0-9]+/introduction", link)]
                    if not source.endswith("/introduction"):
                        if len(introductions) != 1:
                            raise ValueError("No unique published introduction link")
                        page, source = fetch(client, introductions[0])
                if key in APPLIANCE_PRODUCTS:
                    build, models, source, model_source = appliance_metadata(
                        client, key, product, version, note, page, source,
                    )
                else:
                    build = build_from_note(page, product, version)
            except (ValueError, httpx.HTTPError) as exc:
                print(product.name, version, type(exc).__name__, "retaining previous release", flush=True)
                continue
            groups: dict[str, set[str]] = {build: models if key in APPLIANCE_PRODUCTS else set()}
            if key in LAN_PRODUCTS:
                try:
                    groups = lan_groups(page, product, version, build)
                except ValueError:
                    # No model suggestion when the source's full qualification is ambiguous.
                    continue
                # A complete, exact model-list revision supersedes the older mapping.
                rows = {identity: row for identity, row in rows.items() if identity[0] != version}
            if key not in APPLIANCE_PRODUCTS and product.models and note + "/" + product.models in page.links:
                try:
                    model_page, _ = fetch(client, note + "/" + product.models)
                    groups = model_groups(model_page, product, version, build)
                except (ValueError, httpx.HTTPError):
                    # Family-level publication is still evidence of a release,
                    # but must never become an arbitrary model match.
                    pass
            for revision, models in groups.items():
                kind = ("standard" if revision == build else "special") if models else "family"
                identity = version, revision, kind
                existing = rows.get(identity)
                if existing and not set(existing["models"]) <= models:
                    print(product.name, version, "retaining previous model evidence", flush=True)
                    continue
                # A verified model mapping supersedes the earlier family-only
                # row for that same build. A transient failure cannot downgrade it.
                if kind != "family":
                    rows.pop((version, revision, "family"), None)
                elif any((version, revision, scope) in rows for scope in ("standard", "special")):
                    continue
                rows[identity] = dict(
                    version=version, build=revision, models=sorted(models), source=source, kind=kind,
                )
                if key in APPLIANCE_PRODUCTS:
                    rows[identity]["compatibility_source"] = model_source
            checked += 1
        if not checked:
            raise ValueError("No release identities verified")
    publish(directory, list(rows.values()))


def publish(directory: Path, rows: list[Release]) -> None:
    target = directory / "releases.json"
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as pending:
        try:
            json.dump({"checked_at": datetime.now(UTC).isoformat(), "items": rows}, pending)
            pending.flush()
            os.fsync(pending.fileno())
            Path(pending.name).replace(target)
        finally:
            Path(pending.name).unlink(missing_ok=True)
