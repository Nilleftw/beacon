"""Seed an isolated demo with reviewed vendor advisories and synthetic assets."""

from pathlib import Path
from uuid import UUID

from sqlalchemy import Engine

from fortiwatch.cisco_db import import_cisco
from fortiwatch.cisco_firewall import REVIEWED_FIREWALL_REVISIONS
from fortiwatch.cisco_matching import REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS
from fortiwatch.cisco_source import (
    MAX_DOCUMENT_BYTES,
    Fetcher,
    archive_cisco,
    fetch_cisco,
    valid_path,
    verify_document,
)
from fortiwatch.findings import evaluate_asset
from fortiwatch.importer import import_advisory_description, import_csaf
from fortiwatch.inventory import AssetInput, TrustedPrincipal, create_asset, create_site

SITE_NAME = "Demo Lab"
ROOT = Path(__file__).resolve().parents[1]
FIREWALL_ADVISORY = "cisco-sa-asa-ftd-logging-dos-ZXXNesfN"
IOS_XE_ADVISORY = "cisco-sa-iosxe-tls-dos-TVgLDEZL"
FORTINET_ADVISORY = "FG-IR-26-247"


def load_reviewed_cisco(
    archive: Path, path: str, digest: str, fetch: Fetcher = fetch_cisco,
) -> tuple[bytes, bytes]:
    valid_path(path)
    filename = archive / "cisco" / path.removesuffix(".json") / f"{digest}.json"
    checksum_file = filename.with_suffix(".sha512")
    if filename.is_file() and checksum_file.is_file():
        with filename.open("rb") as stream:
            raw = stream.read(MAX_DOCUMENT_BYTES + 1)
        with checksum_file.open("rb") as stream:
            checksum = stream.read(1001)
        identity = verify_document(raw, checksum, path)
    else:
        identity, raw, checksum = archive_cisco(archive, path, fetch)
    if identity["sha256"] != digest:
        raise ValueError("Cisco work demo advisory differs from the reviewed revision")
    return raw, checksum


def seed_work_demo(
    owner: Engine, app: Engine, tenant: UUID, principal: TrustedPrincipal, archive: Path,
) -> None:
    reviewed = dict(REVIEWED_FIREWALL_REVISIONS | REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS)
    for advisory_id in (IOS_XE_ADVISORY, FIREWALL_ADVISORY):
        path = f"2026/{advisory_id.lower()}.json"
        raw, checksum = load_reviewed_cisco(archive, path, reviewed[advisory_id])
        import_cisco(owner, raw, checksum, path)

    fixture = ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json"
    source = ("https://filestore.fortinet.com/fortiguard/psirt/"
              "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json")
    fortinet = import_csaf(owner, fixture.read_bytes(), source)
    summary = ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html"
    import_advisory_description(owner, FORTINET_ADVISORY, str(fortinet["content_sha256"]),
                                summary.read_bytes(), f"https://fortiguard.fortinet.com/psirt/{FORTINET_ADVISORY}")
    site = create_site(app, principal, tenant, SITE_NAME)
    for hostname, vendor, product, version, model, advisory in (
        ("manager-lab.example", "fortinet", "fortimanager", "7.4.9", None, FORTINET_ADVISORY),
        ("iosxe-lab.example", "cisco", "ios_xe", "17.9.1", None, IOS_XE_ADVISORY),
        ("asa-lab.example", "cisco", "asa", "9.20.3.4", "FPR-1010", FIREWALL_ADVISORY),
        ("ftd-lab.example", "cisco", "ftd", "7.4.2", "FPR-2110", FIREWALL_ADVISORY),
    ):
        asset = create_asset(app, principal, tenant, AssetInput(
            site, hostname, vendor, product, version, model=model,
        ))
        result = evaluate_asset(app, principal, tenant, asset, vendor, advisory)
        if result["match_state"] != "AFFECTED":
            raise RuntimeError("A reviewed work demo asset did not match its advisory")
