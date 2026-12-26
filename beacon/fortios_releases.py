"""Public release-note metadata only. Never fetch a URL supplied by inventory."""

import fcntl
import json
import os
import re
import tempfile
from datetime import UTC, datetime
from functools import lru_cache
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

import httpx

ROOT = "https://docs.fortinet.com"
INDEX = ROOT + "/product/fortigate"
CURRENT = Path(os.environ.get(
    "BEACON_RUNTIME_FORTIOS_CATALOG_PATH",
    str(Path(__file__).resolve().parents[1] / "data" / "fortios-releases.json"),
))
SKU = re.compile(r"(?:FG|FGR|FWF|FFW|FGT)[_-][A-Z0-9]+(?:[_-][A-Z0-9]+)*")
OBSERVED = re.compile(r"v?([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:\.?[FM])?-build([0-9]{4})")
Release = dict[str, str | list[str]]


class Document(HTMLParser):
    def __init__(self, html: str):
        super().__init__()
        self.links: set[str] = set()
        self.blocks: list[tuple[str, str]] = []
        self.tag = ""
        self.parts: list[str] = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.links.add(dict(attrs).get("href") or "")
        if tag in ("td", "h1", "h2", "h3", "title") or (tag == "p" and not self.tag):
            self.tag, self.parts = tag, []
        elif tag == "br":
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self.tag:
            self.parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == self.tag:
            self.blocks.append((tag, " ".join("".join(self.parts).split())))
            self.tag = ""


def parse_note(html: str, version: str, url: str) -> list[Release]:
    blocks = Document(html).blocks
    builds = [
        m[1]
        for tag, text in blocks
        if tag == "p"
        and (
            m := re.fullmatch(
                r"This guide provides release information for FortiOS "
                rf"{re.escape(version)} build ([0-9]{{4}})\.?",
                text,
                re.I,
            )
        )
    ]
    if (
        len(builds) != 1
        or blocks.count(("h2", "Supported models")) != 1
        or ("p", f"FortiOS {version} supports the following models.") not in blocks
        or html.lower().count("<table") != html.lower().count("</table>")
    ):
        raise ValueError("Missing or conflicting release identity")
    general, special = set[str](), dict[str, set[str]]()
    section = ""
    pending = None
    for tag, text in blocks:
        if tag in ("h1", "h2", "h3"):
            if pending is not None or (section == "special" and not special):
                raise ValueError("Incomplete model table")
            section = {
                "Supported models": "standard",
                "Special branch supported models": "special",
                "FortiGate 6000 and 7000 support": "chassis",
            }.get(text, "")
            if "special branch" in text.lower() and not section:
                raise ValueError("Unknown special branch format")
        elif tag == "td" and section:
            if pending is None:
                pending = text
                continue
            if section == "special":
                match = re.fullmatch(r"is released on build ([0-9]{4})\.?", text, re.I)
                if not match or not SKU.fullmatch(pending.upper()):
                    raise ValueError("Unresolved special build")
                if any(pending.upper() in models for models in special.values()):
                    raise ValueError("Conflicting special branch evidence")
                special.setdefault(match[1], set()).add(pending.upper())
            elif pending in {
                "FortiGate",
                "FortiGate VM",
                "FortiGate Rugged",
                "FortiWiFi",
                "FortiFirewall",
            } or (section == "chassis" and SKU.fullmatch(pending)):
                for item in text.upper().split(","):
                    model = re.sub(r"- +", "-", item.strip())
                    if SKU.fullmatch(model):
                        general.add(model)
            pending = None
    if pending is not None or not general or ("special branch" in html.lower() and not special):
        raise ValueError("Incomplete supported models")
    general.difference_update(*special.values())
    if not general:
        raise ValueError("Empty standard release")
    return [
        dict(version=version, build=build, models=sorted(models), source=url, kind=kind)
        for kind, groups in (("standard", {builds[0]: general}), ("special", special))
        for build, models in groups.items()
    ]


def download(client: httpx.Client, url: str, *, note: bool = False) -> tuple[str, str]:
    target = url
    for _ in range(3):
        with client.stream("GET", target, headers={"Accept-Encoding": "identity"}) as response:
            if (note or url == INDEX) and response.is_redirect:
                target = urljoin(target, response.headers["location"])
                suffix = (
                    r"/[0-9]+/introduction-and-supported-models/?" if note else r"/[0-9]{1,2}\.[0-9]{1,2}"
                )
                if not re.fullmatch(re.escape(url) + suffix, target):
                    raise ValueError("Unexpected release redirect")
                continue
            if (
                response.status_code != 200
                or response.headers.get("content-encoding", "identity") != "identity"
                or not response.headers.get("content-type", "").startswith("text/html")
            ):
                raise ValueError("Unexpected documentation response")
            data = bytearray()
            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > 2_000_000:
                    raise ValueError("Oversized documentation page")
                data.extend(chunk)
            return data.decode(), target
    raise ValueError("Too many redirects")


def numeric(value: str) -> tuple[int, ...]:
    return tuple(map(int, value.split(".")))


def discover(client: httpx.Client) -> list[str]:
    branches = {
        m[1]
        for link in Document(download(client, INDEX)[0]).links
        if (m := re.fullmatch(r"/product/fortigate/([0-9]{1,2}\.[0-9]{1,2})", link))
    }
    versions: list[str] = []
    for branch in sorted(branches, key=numeric, reverse=True)[:6]:
        try:
            page = Document(download(client, INDEX + "/" + branch)[0])
        except (ValueError, httpx.HTTPError):
            continue
        pattern = rf"/document/fortigate/({re.escape(branch)}\.[0-9]{{1,3}})/fortios-release-notes"
        versions.extend(
            sorted(
                {m[1] for link in page.links if (m := re.fullmatch(pattern, link))}, key=numeric, reverse=True
            )[:32]
        )
    if not versions:
        raise ValueError("No published release links")
    return versions


@lru_cache(maxsize=2)
def _read(path: Path, inode: int, modified: int) -> list[Release]:
    payload = json.loads(path.read_bytes())
    rows: list[Release] = payload["items"]
    return rows


def releases(path: Path | None = None) -> list[Release]:
    path = path or CURRENT
    try:
        stat = path.stat()
        return _read(path, stat.st_ino, stat.st_mtime_ns)
    except FileNotFoundError:
        return []


def sku(model: str | None) -> str:
    value = (model or "").strip().upper()
    value = re.sub(r"^FORTIGATE[ -]+", "FG-", value)
    return "FG-" + value if re.fullmatch(r"[0-9][A-Z0-9-]*", value) else value


def verified(version: str, build: str, model: str | None) -> bool:
    return any(
        row["version"] == version and row["build"] == build and sku(model) in row["models"]
        for row in releases()
    )


def refresh(path: Path = CURRENT, transport: httpx.BaseTransport | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with (
        path.with_suffix(".lock").open("a") as lock,
        httpx.Client(timeout=12, trust_env=False, transport=transport, follow_redirects=False) as client,
    ):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        by_version: dict[str, list[Release]] = {}
        for row in releases(path):
            by_version.setdefault(str(row["version"]), []).append(row)
        checked = 0
        for version in discover(client):
            url = ROOT + "/document/fortigate/" + version + "/fortios-release-notes"
            try:
                html, source = download(client, url, note=True)
                rows = parse_note(html, version, source)
                old = by_version.get(version, [])
                if any(
                    not any(
                        r["build"] == prev["build"] and set(prev["models"]) <= set(r["models"]) for r in rows
                    )
                    for prev in old
                ):
                    raise ValueError("Previously verified mapping disappeared")
            except (ValueError, httpx.HTTPError) as exc:
                print(version, type(exc).__name__, "retaining previous evidence")
                continue
            by_version[version] = rows
            checked += 1
        if not checked:
            raise ValueError("No releases verified")
        items = [row for rows in by_version.values() for row in rows]
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as pending:
            try:
                json.dump({"checked_at": datetime.now(UTC).isoformat(), "items": items}, pending)
                pending.flush()
                os.fsync(pending.fileno())
                os.replace(pending.name, path)
            finally:
                Path(pending.name).unlink(missing_ok=True)
        print("Verified releases:", checked, "catalog entries:", len(items))


if __name__ == "__main__":
    refresh()
