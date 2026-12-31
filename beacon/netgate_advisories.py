"""Bounded official Netgate pfSense clear-signed security advisory source.

Immutable evidence is the original signed document, not a reconstructed CNA.
The pinned public key's primary fingerprint is published at
https://www.netgate.com/security (verified 2026-12-29). No runtime key discovery.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, date, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Literal
from urllib.parse import urljoin

from beacon import netgate
from beacon.matching import Applicability, AssetSoftware

INDEX_URL = "https://docs.netgate.com/advisories/"
FINGERPRINT = "E345EF8C4539E974943C831D13B987FD9214F8DA"
KEYRING = Path(__file__).with_name("netgate-security.gpg")
KEYRING_SHA256 = "0f03a1434df2a52899e3860ebb49ce37040db49a43bde592a29daa24f05094e0"
NETGATE_MATCHER_REVISION = "netgate-direct-v1"
MAX_DOCUMENT = 256_000
MAX_INDEX = 2_000_000
ADVISORY_ID = re.compile(r"pfSense-SA-[0-9]{2}_[0-9]{2}\.[A-Za-z0-9_-]+")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
AFFECTS = re.compile(r"pfSense (Plus|CE) software versions?\s*(<=|<|=)?\s*([^ ]+)")
CORRECTED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC "
                       r"\(pfSense (Plus|CE) [A-Za-z0-9_.-]+, ([0-9.p-]+)\)")


@dataclass(frozen=True)
class Summary:
    id: str
    url: str
    announced: date
    updated: date


@dataclass(frozen=True)
class Bound:
    product: str
    comparison: str
    version: str


@dataclass(frozen=True)
class Advisory:
    id: str
    url: str
    digest: str
    title: str
    announced: date
    updated: date
    cves: tuple[str, ...]
    affected: tuple[Bound, ...]
    corrected: tuple[tuple[str, str], ...]
    complete_scope: bool

    @property
    def advisory_id(self) -> str:
        return self.id

    @property
    def products(self) -> frozenset[str]:
        # Incomplete/ambiguous vendor-described scope remains reviewable for
        # both legacy editions instead of falsely excluding a device.
        return (frozenset(bound.product for bound in self.affected) if self.complete_scope
                else frozenset(netgate.PRODUCTS))


class _Index(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.row: list[str] | None = None
        self.cell: list[str] | None = None
        self.href: str | None = None
        self.rows: list[tuple[list[str], str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self.row, self.href = [], None
        elif tag in ("td", "th") and self.row is not None:
            self.cell = []
        elif tag == "a" and self.cell is not None and not self.row:
            if self.href is not None:
                raise ValueError("Multiple links in Netgate advisory index row")
            self.href = dict(attrs).get("href")

    def handle_data(self, data: str) -> None:
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.row is not None:
            self.rows.append((self.row, self.href))
            self.row = None


def _date(value: str) -> date:
    result = date.fromisoformat(value)
    if result.isoformat() != value or result > datetime.now(UTC).date():
        raise ValueError("Invalid Netgate advisory date")
    return result


def parse_index(raw: bytes) -> list[Summary]:
    if len(raw) > MAX_INDEX:
        raise ValueError("Netgate advisory index exceeds limit")
    parser = _Index()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    rows: dict[str, Summary] = {}
    header = False
    for values, href in parser.rows:
        if values == ["Advisory Name", "Announced", "Last Updated"]:
            header = True
            continue
        if not values or not values[0].startswith("pfSense-SA-"):
            continue
        if not header or len(values) != 3 or not ADVISORY_ID.fullmatch(values[0]) or href is None:
            raise ValueError("Unexpected Netgate advisory index row")
        url = urljoin(INDEX_URL, href)
        advisory_id = values[0]
        if netgate.official_advisory_url(url) is None or url.rsplit("/", 1)[1] != advisory_id + ".asc":
            raise ValueError("Unexpected Netgate advisory index link")
        announced, updated = _date(values[1]), _date(values[2] or values[1])
        if advisory_id in rows or len(rows) >= 500:
            raise ValueError("Invalid Netgate advisory index identity")
        rows[advisory_id] = Summary(advisory_id, url, announced, max(announced, updated))
    if not header or not rows:
        raise ValueError("Missing Netgate security advisory index")
    return sorted(rows.values(), key=lambda row: (row.updated, row.id), reverse=True)


def verified_message(raw: bytes, *, executable: str = "gpgv") -> str:
    """Verify the complete clear-signed message against the pinned RSA fingerprint."""
    if not raw or len(raw) > MAX_DOCUMENT or b"\x00" in raw:
        raise ValueError("Netgate advisory exceeds document bound")
    if hashlib.sha256(KEYRING.read_bytes()).hexdigest() != KEYRING_SHA256:
        raise ValueError("Netgate advisory keyring integrity failure")
    try:
        completed = subprocess.run(
            [executable, "--status-fd", "2", "--output", "-", "--keyring", str(KEYRING), "-"],
            input=raw, capture_output=True, check=False, timeout=15,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Netgate advisory signature verification unavailable") from exc
    lines = completed.stderr.splitlines()
    signatures = [line.split() for line in lines if line.startswith(b"[GNUPG:] VALIDSIG ")]
    if (completed.returncode != 0 or len(signatures) != 1 or len(signatures[0]) != 12
            or signatures[0][2] != FINGERPRINT.encode("ascii")
            or signatures[0][-1] != FINGERPRINT.encode("ascii")
            or signatures[0][9] not in {b"8", b"9", b"10"}
            or len(completed.stdout) > MAX_DOCUMENT):
        raise ValueError("Unverified Netgate advisory signature")
    # gpgv emits precisely the signed plaintext, but reject extraneous armor
    # or unsigned trailing content rather than trusting its permissive parser.
    _cleartext(raw)
    return completed.stdout.decode("utf-8")


def _cleartext(raw: bytes) -> str:
    normalized = raw.replace(b"\r\n", b"\n")
    if (not raw or len(raw) > MAX_DOCUMENT or b"\x00" in raw
            or not normalized.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----\n")
            or normalized.count(b"-----BEGIN PGP SIGNED MESSAGE-----") != 1
            or normalized.count(b"-----BEGIN PGP SIGNATURE-----") != 1
            or normalized.count(b"-----END PGP SIGNATURE-----") != 1
            or not normalized.rstrip().endswith(b"-----END PGP SIGNATURE-----")):
        raise ValueError("Unexpected Netgate advisory clear-sign armor")
    header, separator, body = normalized.partition(b"\n\n")
    if not separator or b"\nHash: " not in header:
        raise ValueError("Missing Netgate advisory clear-sign header")
    signed, separator, _ = body.partition(b"\n-----BEGIN PGP SIGNATURE-----")
    if not separator:
        raise ValueError("Missing Netgate advisory clear-sign signature")
    return b"\n".join(line[2:] if line.startswith(b"- ") else line
                      for line in signed.split(b"\n")).decode("utf-8")


def read_retained(raw: bytes, url: str, expected_digest: str | None = None) -> Advisory:
    """Re-read immutable evidence already authenticated by parse_advisory on ingestion."""
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("Retained Netgate advisory digest mismatch")
    return parse_message(_cleartext(raw), url, digest)


def parse_message(message: str, url: str, digest: str) -> Advisory:
    """Parse authenticated plaintext. `parse_advisory` is the network boundary."""
    if netgate.official_advisory_url(url) is None:
        raise ValueError("Unapproved Netgate advisory source URL")
    advisory_id = url.rsplit("/", 1)[1].removesuffix(".asc")
    if not re.search(r"^" + re.escape(advisory_id) + r"\s+Security Advisory\s*$", message, re.M):
        raise ValueError("Netgate advisory and source identity differ")
    header, separator, history = message.partition("0.   Revision History")
    if not separator:
        # Older vendor advisories may not use this heading; retain no invented
        # updated date or matching evidence until reviewed.
        raise ValueError("Unrecognized Netgate advisory header")
    fields: dict[str, list[str]] = {}
    active: str | None = None
    for line in header.splitlines():
        if match := re.fullmatch(r"([A-Za-z ]+):\s*(.*)", line):
            active = match[1]
            if active in fields:
                raise ValueError("Duplicate Netgate advisory field")
            fields[active] = [match[2].strip()]
        elif active and line.startswith(" ") and line.strip():
            fields[active].append(line.strip())
        elif not line.strip():
            active = None
    title = " ".join(fields.get("Topic", []))
    if not title or len(title) > 400 or len(fields.get("Announced", [])) != 1:
        raise ValueError("Netgate advisory missing title or date")
    announced = _date(fields["Announced"][0])
    history_header = history.partition("I.   Background")[0]
    revisions = [_date(value) for value in re.findall(
        r"^v[0-9]+\.[0-9]+\s+([0-9-]{10})\s+", history_header, re.M)]
    updated = max([announced, *revisions])
    cve_fields = fields.get("CVE ID", [])
    cves = tuple(sorted(set(CVE.findall(" ".join(cve_fields)))))
    if len(cves) > 20:
        raise ValueError("Netgate advisory CVE list exceeds limit")
    affected: list[Bound] = []
    corrected: list[tuple[str, str]] = []
    scope = fields.get("Affects", [])
    category = " ".join(fields.get("Category", []))
    complete = bool(scope and category in {"pfSense Base System", "pfSense Base System and Captive Portal"})
    for value in scope:
        match = AFFECTS.fullmatch(value)
        if not match:
            complete = False
            continue
        product = "pfsense " + match[1].casefold()
        if netgate.version(product, match[3]) is None or any(bound.product == product for bound in affected):
            complete = False
            continue
        affected.append(Bound(product, match[2] or "=", match[3]))
    for value in fields.get("Corrected", []):
        match = CORRECTED.fullmatch(value)
        if not match:
            continue
        product = "pfsense " + match[1].casefold()
        if netgate.version(product, match[2]) is not None:
            corrected.append((product, match[2]))
    return Advisory(advisory_id, url, digest, title, announced, updated, cves,
                    tuple(affected), tuple(corrected), complete)


def parse_advisory(raw: bytes, url: str, *, executable: str = "gpgv") -> Advisory:
    return parse_message(verified_message(raw, executable=executable), url, hashlib.sha256(raw).hexdigest())


def evaluate(advisory: Advisory, software: AssetSoftware, *, advisory_id: str | None = None,
             released: frozenset[tuple[str, str]] = frozenset()) -> Applicability:
    def verdict(state: Literal["AFFECTED", "NOT_AFFECTED", "UNKNOWN"], reason: str,
                pointers: tuple[str, ...] = (), fixed: str | None = None) -> Applicability:
        return Applicability(state, "UNKNOWN", advisory_id or advisory.advisory_id,
                             advisory.digest, pointers, reason, fixed)

    product = netgate.product(software.product)
    actual = netgate.version(product or "", software.version)
    if (not advisory.complete_scope or product is None or actual is None
            or software.platform or software.edition):
        return verdict("UNKNOWN", "Netgate advisory or inventory edition requires review")
    bounds = [bound for bound in advisory.affected if bound.product == product]
    if len(bounds) != 1:
        return verdict("UNKNOWN", "Netgate advisory does not explicitly identify this edition")
    bound = bounds[0]
    end = netgate.version(product, bound.version)
    if end is None:
        return verdict("UNKNOWN", "Netgate advisory version bound requires review")
    affected = (actual <= end if bound.comparison == "<=" else actual < end if bound.comparison == "<"
                else actual == end)
    fixes = [(netgate.version(product, value), value) for family, value in advisory.corrected
             if family == product]
    verified = [value for key, value in fixes if key is not None and (product, value) in released
                and (key >= end if bound.comparison == "<" else key > end)]
    if affected:
        fixed = verified[0] if len(set(verified)) == 1 else None
        return verdict("AFFECTED",
                       "Installed release is within the vendor's explicit affected edition range; "
                       "System Patches and configuration are not inventoried", ("Affects",), fixed)
    if any(actual == key for key, _ in fixes if key is not None
           and (key >= end if bound.comparison == "<" else key > end)):
        return verdict("NOT_AFFECTED", "Vendor explicitly identifies this edition and release as corrected",
                       ("Affects", "Corrected"))
    return verdict("UNKNOWN", "Release is outside the named range but no exact corrected release is verified")
