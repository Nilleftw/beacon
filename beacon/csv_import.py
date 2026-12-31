"""Tenant-scoped CSV asset preview and all-or-none commit."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, insert, select, tuple_

from beacon import hpe_aruba, junos_version, mikrotik, netgate, panos, ubiquiti
from beacon.cisco_aireos import aireos_release
from beacon.cisco_firewall import FIREWALL_PRODUCTS, firewall_hardware, firewall_release
from beacon.cisco_ios import ios_release
from beacon.cisco_ise import ise_release
from beacon.cisco_matching import ios_xe_release
from beacon.cvelist import numeric
from beacon.db import Asset, Site
from beacon.fortinet import PRODUCTS
from beacon.fortios_releases import OBSERVED
from beacon.inventory import AssetInput, TrustedPrincipal, _validate_asset, authorize
from beacon.jobs import INITIAL_CSV_JOBS, enqueue_asset_evaluations
from beacon.matching import parse_installed_version
from beacon.meraki_matching import MERAKI_PRODUCTS, meraki_model_supported, meraki_version_supported
from beacon.product_releases import APPLIANCE_OBSERVED, APPLIANCE_PRODUCTS
from beacon.software_identity import inventory_product, inventory_vendor
from beacon.vendor_modules import PUBLIC
from beacon.vendor_products import PRODUCTS as VENDOR_PRODUCTS

MAX_CSV_BYTES = 1_000_000
MAX_CSV_ROWS = 500
HEADER = ("site_id", "hostname", "vendor", "product", "version", "platform", "edition", "model")
NAME_HEADER = ("site_name", *HEADER[1:])
EXTERNAL_ID_COLUMN = "external_id"

# Exact vendor display names only; inventory and evaluation use the canonical
# IDs. Never infer a vendor from a model or unrecognized software string.
_CSV_VENDOR_ALIASES = {
    "palo alto networks": "palo_alto", "juniper networks": "juniper",
    "juniper networks, inc.": "juniper", "ubiquiti inc": "ubiquiti",
    "hpe aruba": "hpe", "hpe aruba networking": "hpe", "hewlett packard enterprise": "hpe",
    "mikrotik": "mikrotik", "netgate": "netgate",
}


def csv_vendor(value: str) -> str:
    return _CSV_VENDOR_ALIASES.get(inventory_vendor(value), value)


@dataclass(frozen=True)
class CSVProblem:
    row: int
    code: str


@dataclass(frozen=True)
class CSVPreview:
    sha256: str
    row_count: int
    rows: tuple[AssetInput, ...]
    problems: tuple[CSVProblem, ...]
    warnings: tuple[CSVProblem, ...]


def assessment_warnings(
    rows: list[tuple[int, AssetInput]], *, allow_unknown_version: bool = False,
    require_supported_model: bool = True,
) -> tuple[CSVProblem, ...]:
    """Explain matcher limits without changing valid inventory or its identity."""
    families = {
        "cisco": {"ios", "ios_xe", "ise", "aireos", *FIREWALL_PRODUCTS, *MERAKI_PRODUCTS},
        "fortinet": {product for product, _ in PRODUCTS.values()},
        **{vendor: set(VENDOR_PRODUCTS[vendor]) for vendor in PUBLIC},
    }
    warnings = []
    for row_number, asset in rows:
        vendor = inventory_vendor(csv_vendor(asset.vendor))
        product = inventory_product(vendor, asset.product)
        supported = families.get(vendor, set())
        unknown = allow_unknown_version and asset.version == "UNKNOWN"
        if product not in supported:
            misplaced = asset.platform is not None and inventory_product(vendor, asset.platform) in supported
            code = "SOFTWARE_FAMILY_IN_PLATFORM" if misplaced else "UNSUPPORTED_SOFTWARE_FAMILY"
        elif product == "forticlient" or vendor == "ubiquiti" and product in ubiquiti.REVIEW_REQUIRED:
            code = "UNSUPPORTED_SOFTWARE_FAMILY"
        elif asset.platform is not None or asset.edition is not None:
            code = "UNSUPPORTED_SOFTWARE_QUALIFIERS"
        elif vendor in PUBLIC:
            # Exact supported inventory families, not a proof of applicability.
            # These are the same bounded version dialects used by the CNA
            # matchers. Unknown or absent hardware remains inventory evidence.
            own = ubiquiti.OS_SCOPES.get(asset.product.casefold()) if vendor == "ubiquiti" else None
            if (own and asset.model
                    and asset.model.strip().casefold() not in {model.casefold() for model in own}):
                code = "UNSUPPORTED_SOFTWARE_QUALIFIERS"
            elif unknown:
                continue
            elif vendor == "juniper":
                if (junos_version.key(asset.version) is not None
                        and not (product == "junos os" and asset.version.endswith("-EVO"))):
                    continue
                code = "UNSUPPORTED_VERSION_FORMAT"
            elif vendor == "hpe":
                if hpe_aruba.version(asset.version, product) is not None:
                    continue
                code = "UNSUPPORTED_VERSION_FORMAT"
            elif vendor == "mikrotik":
                if mikrotik.version(asset.version) is not None:
                    continue
                code = "UNSUPPORTED_VERSION_FORMAT"
            elif vendor == "netgate":
                if netgate.version(product, asset.version) is not None:
                    continue
                code = "UNSUPPORTED_VERSION_FORMAT"
            elif vendor == "palo_alto":
                if panos.version(asset.version) is not None:
                    continue
                code = "UNSUPPORTED_VERSION_FORMAT"
            else:
                if numeric(asset.version) is not None:
                    continue
                code = "UNSUPPORTED_VERSION_FORMAT"
        elif vendor == "cisco" and product in FIREWALL_PRODUCTS:
            if require_supported_model and firewall_hardware(product, asset.model) is None:
                code = "UNSUPPORTED_CISCO_FIREWALL_MODEL"
            elif not unknown and not firewall_release(product, asset.version):
                code = "UNSUPPORTED_VERSION_FORMAT"
            else:
                continue
        elif vendor == "cisco" and product in MERAKI_PRODUCTS:
            if require_supported_model and not meraki_model_supported(product, asset.model):
                code = "UNSUPPORTED_SOFTWARE_QUALIFIERS"
            elif not unknown and not meraki_version_supported(product, asset.version):
                code = "UNSUPPORTED_VERSION_FORMAT"
            else:
                continue
        elif vendor == "cisco" and product == "ise":
            if unknown or ise_release(asset.version) is not None:
                continue
            code = "UNSUPPORTED_VERSION_FORMAT"
        elif vendor == "cisco" and product == "aireos":
            if unknown or aireos_release(asset.version) is not None:
                continue
            code = "UNSUPPORTED_VERSION_FORMAT"
        elif vendor == "cisco" and product == "ios":
            if unknown or ios_release(asset.version) is not None:
                continue
            code = "UNSUPPORTED_VERSION_FORMAT"
        elif vendor == "cisco":
            if unknown or ios_xe_release(asset.version, asset.model) is not None:
                continue
            code = "UNSUPPORTED_VERSION_FORMAT"
        elif (product == "fortios" and OBSERVED.fullmatch(asset.version)
              or product in APPLIANCE_PRODUCTS and APPLIANCE_OBSERVED.fullmatch(asset.version)):
            # A syntactically valid observation is inventory, even before verification.
            continue
        elif unknown:
            continue
        else:
            try:
                parse_installed_version(product, asset.version)
            except ValueError:
                code = "UNSUPPORTED_VERSION_FORMAT"
            else:
                continue
        warnings.append(CSVProblem(row_number, code))
    return tuple(warnings)


class CSVPreviewChanged(ValueError):
    """The submitted file or resolved destination differs from the preview."""


class CSVImportError(ValueError):
    def __init__(self, problems: tuple[CSVProblem, ...]):
        self.problems = problems
        super().__init__("CSV import has unresolved validation problems")


def _parse_rows(
    connection: Connection, tenant_id: UUID, raw: bytes,
) -> tuple[list[tuple[int, AssetInput]], list[CSVProblem], int]:
    if len(raw) > MAX_CSV_BYTES:
        raise ValueError("CSV exceeds byte limit")
    text = raw.decode("utf-8-sig")
    if "\x00" in text:
        raise ValueError("CSV contains NUL")
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    header = tuple(next(reader, ()))
    has_external_id = bool(header) and header[-1] == EXTERNAL_ID_COLUMN
    base_header = header[:-1] if has_external_id else header
    if base_header not in (HEADER, NAME_HEADER):
        raise ValueError("CSV header mismatch")
    by_name = base_header == NAME_HEADER
    pending: list[tuple[int, str, list[str]]] = []
    problems: list[CSVProblem] = []
    row_count = 0
    try:
        for row_number, cells in enumerate(reader, start=2):
            if not any(cell.strip() for cell in cells):
                continue
            row_count += 1
            if row_count > MAX_CSV_ROWS:
                raise ValueError("CSV row limit exceeded")
            if len(cells) != len(header):
                problems.append(CSVProblem(row_number, "INVALID_COLUMN_COUNT"))
                continue
            if any(cell.lstrip().startswith(("=", "+", "-", "@")) for cell in cells):
                problems.append(CSVProblem(row_number, "FORMULA_LIKE_VALUE"))
                continue
            site_ref = cells[0]
            if by_name:
                if not site_ref or site_ref != site_ref.strip() or len(site_ref) > 120:
                    problems.append(CSVProblem(row_number, "INVALID_SITE_NAME"))
                    continue
            else:
                try:
                    UUID(site_ref)
                except ValueError:
                    problems.append(CSVProblem(row_number, "INVALID_SITE_ID"))
                    continue
            pending.append((row_number, site_ref, cells))
    except csv.Error as exc:
        raise ValueError("malformed CSV") from exc
    if row_count == 0:
        raise ValueError("CSV has no rows")
    names = {site_ref for _, site_ref, _ in pending} if by_name else set()
    site_ids: dict[str, UUID] = {
        name: site_id for name, site_id in connection.execute(select(Site.name, Site.id).where(
            Site.tenant_id == tenant_id, Site.name.in_(names),
        )).all()
    } if names else {}
    parsed: list[tuple[int, AssetInput]] = []
    for row_number, site_ref, cells in pending:
        if by_name and site_ref not in site_ids:
            problems.append(CSVProblem(row_number, "UNKNOWN_SITE"))
            continue
        site_id = site_ids[site_ref] if by_name else UUID(site_ref)
        data = AssetInput(
            site_id=site_id, hostname=cells[1].lower(), vendor=csv_vendor(cells[2]), product=cells[3],
            version=cells[4], platform=cells[5] or None,
            edition=cells[6] or None, model=cells[7] or None,
            external_id=(cells[8] or None) if has_external_id else None,
        )
        try:
            _validate_asset(data)
        except ValueError:
            problems.append(CSVProblem(row_number, "INVALID_ASSET_FIELD"))
            continue
        parsed.append((row_number, data))
    return parsed, problems, row_count


def _preview_with_connection(
    connection: Connection, tenant_id: UUID, raw: bytes, *, lock_sites: bool = False,
) -> CSVPreview:
    parsed, problems, count = _parse_rows(connection, tenant_id, raw)
    sites = {item.site_id for _, item in parsed}
    site_query = select(Site.id, Site.name, Site.retired_at).where(
        Site.tenant_id == tenant_id, Site.id.in_(sites),
    ).order_by(Site.id)
    if lock_sites:
        site_query = site_query.with_for_update()
    known_sites = {site_id: (name, retired is not None) for site_id, name, retired in
                   connection.execute(site_query)} if sites else {}
    # Scope the preview to the actual resolved workspace and sites, not just
    # bytes. A renamed or replaced site must not silently become the destination.
    resolution = [(number, str(item.site_id), known_sites.get(item.site_id)) for number, item in parsed]
    digest = hashlib.sha256(json.dumps(
        [hashlib.sha256(raw).hexdigest(), str(tenant_id), resolution], ensure_ascii=False,
    ).encode()).hexdigest()
    pairs = {(item.site_id, item.hostname.lower()) for _, item in parsed}
    existing = set(connection.execute(
        select(Asset.site_id, Asset.hostname).where(
            Asset.tenant_id == tenant_id,
            tuple_(Asset.site_id, Asset.hostname).in_(pairs),
        )
    )) if pairs else set()
    ids = {item.external_id for _, item in parsed if item.external_id is not None}
    existing_ids = set(connection.scalars(select(Asset.external_id).where(
        Asset.tenant_id == tenant_id, Asset.external_id.in_(ids),
    ))) if ids else set()
    seen: set[tuple[UUID, str]] = set()
    seen_ids: set[str] = set()
    valid: list[AssetInput] = []
    for row_number, item in parsed:
        pair = (item.site_id, item.hostname.lower())
        if item.site_id not in known_sites:
            problems.append(CSVProblem(row_number, "UNKNOWN_SITE"))
        elif known_sites[item.site_id][1]:
            problems.append(CSVProblem(row_number, "SITE_DECOMMISSIONED"))
        elif item.external_id in seen_ids or item.external_id in existing_ids:
            problems.append(CSVProblem(row_number, "DUPLICATE_EXTERNAL_ID"))
        elif pair in seen:
            problems.append(CSVProblem(row_number, "DUPLICATE_IN_FILE"))
        elif pair in existing:
            problems.append(CSVProblem(row_number, "DUPLICATE_EXISTING"))
        else:
            valid.append(item)
        seen.add(pair)
        if item.external_id is not None:
            seen_ids.add(item.external_id)
    return CSVPreview(digest, count, tuple(valid), tuple(problems),
                      assessment_warnings(parsed))


def preview_asset_csv(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, raw: bytes
) -> CSVPreview:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        return _preview_with_connection(connection, scope.tenant_id, raw)


def commit_asset_csv(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, raw: bytes,
    expected_sha256: str,
) -> tuple[UUID, ...]:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        from beacon.device_models import lock_catalogue, recorded_model

        # Use the same lock order as directory imports before locking sites.
        lock_catalogue(connection)
        preview = _preview_with_connection(connection, scope.tenant_id, raw, lock_sites=True)
        if preview.sha256 != expected_sha256:
            raise CSVPreviewChanged("CSV or destination changed after preview")
        if preview.problems:
            raise CSVImportError(preview.problems)
        imported: list[UUID] = []
        queued = 0

        for row in preview.rows:
            asset_id = uuid4()
            if row.model:
                recorded_model(connection, row.vendor, row.product, row.model)
            connection.execute(insert(Asset).values(
                tenant_id=scope.tenant_id, id=asset_id,
                last_verified_at=datetime.now(UTC), **asdict(row),
            ))
            queued += enqueue_asset_evaluations(
                connection, scope.tenant_id, asset_id, row.vendor, budget=INITIAL_CSV_JOBS - queued,
            )
            from beacon.audit import record_audit

            record_audit(connection, scope.tenant_id, principal.id, "ASSET_CREATED", asset_id)
            imported.append(asset_id)
        return tuple(imported)
