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

from fortiwatch.fortios_releases import ROOT, Document, Release, numeric, releases
from fortiwatch.fortios_sync import configured_directory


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
    "forticlient-ems": Product("FortiClient EMS", "forticlient", "ems-release-notes"),
    "fortiauthenticator": Product(
        "FortiAuthenticator", "fortiauthenticator", "release-notes", "672076/hardware-and-vm-support", "FAC",
    ),
    "cisco-asa": Product("Cisco ASA", "asa", "", vendor="Cisco"),
    "cisco-ftd": Product("Cisco FTD", "ftd", "", vendor="Cisco"),
    "cisco-ise": Product("Cisco ISE", "ise", "", vendor="Cisco"),
}

LAN_PRODUCTS = {"fortiswitch", "fortiap", "fortiap-w2"}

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


def fetch(client: httpx.Client, path: str, suffix: str | None = None) -> tuple[Document, str]:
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
            return ProductDocument(data.decode()), target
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


def read_catalog(directory: Path) -> list[Release]:
    return releases(directory / "releases.json")


def refresh(key: str, directory: Path, transport: httpx.BaseTransport | None = None) -> None:
    product = PRODUCTS[key]
    previous = read_catalog(directory)
    with httpx.Client(timeout=12, trust_env=False, transport=transport, follow_redirects=False) as client:
        if key in {"cisco-asa", "cisco-ftd", "cisco-ise"}:
            from fortiwatch import cisco_asa_releases, cisco_ftd_releases, cisco_ise_releases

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
            try:
                page, source = fetch(client, note, r"/[0-9]+/[a-z0-9-]+/?")
                if key in LAN_PRODUCTS:
                    introductions = [link for link in page.links if re.fullmatch(
                        re.escape(note) + r"/[0-9]+/introduction", link)]
                    if not source.endswith("/introduction"):
                        if len(introductions) != 1:
                            raise ValueError("No unique published introduction link")
                        page, source = fetch(client, introductions[0])
                build = build_from_note(page, product, version)
            except (ValueError, httpx.HTTPError) as exc:
                print(product.name, version, type(exc).__name__, "retaining previous release", flush=True)
                continue
            groups: dict[str, set[str]] = {build: set()}
            if key in LAN_PRODUCTS:
                try:
                    groups = lan_groups(page, product, version, build)
                except ValueError:
                    # No model suggestion when the source's full qualification is ambiguous.
                    continue
                # A complete, exact model-list revision supersedes the older mapping.
                rows = {identity: row for identity, row in rows.items() if identity[0] != version}
            if product.models and note + "/" + product.models in page.links:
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
