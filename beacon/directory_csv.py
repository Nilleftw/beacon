"""Preview and explicitly approve batched, grant-scoped CMDB imports."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, Connection, Engine, insert, or_, select, text, update

from beacon.audit import record_audit
from beacon.cisco_firewall import firewall_release
from beacon.csv_import import MAX_CSV_BYTES, MAX_CSV_ROWS, assessment_warnings, csv_vendor
from beacon.db import Asset, PrincipalGrant, Site, Tenant
from beacon.directory_admin import (
    DirectoryConflict,
    cmdb_id_value,
    customer_code_value,
    directory_role,
    insert_customer,
    validate_name,
)
from beacon.inventory import (
    AssetInput,
    TrustedPrincipal,
    _site_code,
    _validate_asset,
    _validate_external_id,
    _validate_hostname,
    authorize,
    edit_asset_identity,
    set_directory_scope,
)
from beacon.jobs import INITIAL_CSV_JOBS, enqueue_asset_evaluations
from beacon.software_identity import inventory_product, inventory_vendor
from beacon.vendor_modules import ARCHIVE

FIELDS = (
    "customer_code", "customer_cmdb_id", "customer_name", "site_name", "hostname",
    "vendor", "product", "version", "platform", "edition", "model", "external_id", "site_code", "observed_at",
)
SOURCE_CUSTOMER_FIELD = "source_customer_id"
CMDB_COLUMNS = {
    "kund id": "customer_code", "kund": "customer_name", "kundsite": "site_name",
    "fqdn": "hostname", "os": "product", "os-utgåva": "version", "modell": "model",
    "id": "external_id",
}
EDITABLE = frozenset({"hostname", "vendor", "product", "version"})
_EXPLICIT_CISCO_ASA = {"asa", "asav", "cisco asa", "cisco asav"}
_CMDB_DATE_MONTH = (
    r"(?:jan(?:uary|uari)?|feb(?:ruary|ruari)?|mar(?:ch|s)?|apr(?:il)?|may|maj|"
    r"jun(?:e|i)?|jul(?:y|i)?|aug(?:ust|usti)?|sep(?:t(?:ember)?)?|oct(?:ober)?|"
    r"okt(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
_DATE_DAY = r"(?:0?[1-9]|[12][0-9]|3[01])"
_CMDB_DATE = re.compile(
    rf"(?:{_DATE_DAY} {_CMDB_DATE_MONTH}\.?|{_CMDB_DATE_MONTH}\.? {_DATE_DAY},?) 20[0-9]{{2}}",
    re.IGNORECASE | re.ASCII,
)

# Cisco uses compact single-digit components for older ASA image names
# (e.g. asa916-6-k8.bin) and separates newer components with hyphens.
_ASA_IMAGE = re.compile(
    r"asa(?:(?P<compact>[0-9]{3})|(?P<major>[0-9]{1,2})-(?P<minor>[0-9]{1,2})-"
    r"(?P<maintenance>[0-9]{1,2}))(?:-(?P<interim>[1-9][0-9]{0,3}))?(?:-smp)?-k8\.bin",
    re.IGNORECASE | re.ASCII,
)


def _asa_csv_version(raw: str) -> str:
    """Strip recognized display metadata or translate an exact ASA image name."""
    candidate, *suffix = re.split(r"\s+[-–—]\s+", raw.strip(), maxsplit=1)
    if suffix and not _CMDB_DATE.fullmatch(" ".join(suffix[0].split())):
        return raw
    candidate = candidate.strip()
    if firewall_release("asa", candidate):
        return candidate
    image = _ASA_IMAGE.fullmatch(candidate)
    if image is None:
        return raw
    compact = image["compact"]
    if compact:
        major, minor, maintenance = compact[0], compact[1], compact[2]
    else:
        major, minor, maintenance = image["major"], image["minor"], image["maintenance"]
    interim = image["interim"] or ""
    release = f"{major}.{minor}({maintenance}){interim}"
    return release if firewall_release("asa", release) else raw


NIL = UUID(int=0)
MAX_OPTIONS = 1000


@dataclass(frozen=True)
class ExistingDevice:
    id: UUID
    site_id: UUID
    hostname: str
    external_id: str | None
    vendor: str
    product: str
    version: str
    platform: str | None
    edition: str | None
    model: str | None
    retired_at: datetime | None
    last_verified_at: datetime

    def accepts(self, asset: AssetInput) -> bool:
        return (
            self.retired_at is None
            and (asset.external_id is None or self.external_id == asset.external_id)
            and inventory_vendor(self.vendor) == asset.vendor
            and inventory_product(self.vendor, self.product) == asset.product
        )

    def approval_key(self, asset: AssetInput) -> str:
        # Bind a retained UI choice to both the resolved device/observation and
        # the proposed model/version; an equal displayed hostname is not enough.
        return key_for(
            "cmdb-existing-update", str(self.id), str(self.site_id), self.hostname,
            self.external_id, self.vendor, self.product, self.model, self.version,
            self.last_verified_at.isoformat(), asset.model, asset.version,
        )


@dataclass(frozen=True)
class Target:
    customer: UUID | None
    customer_label: str
    customer_key: str | None
    site: UUID | None
    site_key: str | None
    group: str
    existing: ExistingDevice | None = None
    observed: datetime | None = None


@dataclass
class Plan:
    payload: dict[str, object]
    rows: list[tuple[Target, AssetInput]]
    customers: dict[str, tuple[str, str | None, str | None]]
    sites: dict[str, tuple[str, str | None]]
    full_directory: bool
    selected_updates: set[int]


def key_for(*values: object) -> str:
    return hashlib.sha256(json.dumps(values, ensure_ascii=False).encode()).hexdigest()[:32]


def split_site_identity(value: str, explicit_code: str | None = None) -> tuple[str, str | None]:
    match = re.fullmatch(r"([A-Z0-9]+)[ \t]+-[ \t]+(.+)", value, re.DOTALL)
    inferred = _site_code(match[1]) if match else None
    explicit = _site_code(explicit_code)
    if inferred and explicit and inferred != explicit:
        raise ValueError("SITE_REFERENCE_CONFLICT")
    return (match[2].strip() if match else value), explicit or inferred


def _parse(csv_text: str, edits: dict[int, dict[str, str]]) -> list[tuple[int, dict[str, str]]]:
    if len(csv_text.encode()) > MAX_CSV_BYTES or "\x00" in csv_text:
        raise ValueError("CSV_TOO_LARGE")
    text_input = csv_text.removeprefix("\ufeff")
    dialect = "\t" if "\t" in text_input.partition("\n")[0] else ","
    native = False
    reader = csv.reader(io.StringIO(text_input, newline=""), delimiter=dialect, strict=True)
    try:
        labels = [column.strip().lower() for column in next(reader, [])]
        if len(labels) != len(set(labels)):
            raise ValueError("INVALID_DIRECTORY_HEADER")
        if set(CMDB_COLUMNS) - {"id", "modell", "kund", "os-utgåva"} <= set(labels):
            native = True
            names = [CMDB_COLUMNS.get(name, "") for name in labels]
        else:
            if not set(labels) <= {*FIELDS, SOURCE_CUSTOMER_FIELD}:
                raise ValueError("INVALID_DIRECTORY_HEADER")
            names = labels
        if not {"site_name", "hostname", "product"} <= set(names) or not (
            {"customer_code", "customer_cmdb_id"} & set(names)
        ):
            raise ValueError("INVALID_DIRECTORY_HEADER")
        answer: list[tuple[int, dict[str, str]]] = []
        for number, cells in enumerate(reader, 2):
            # CMDB filters can leave empty records (including delimiter-only
            # rows). Keep source row numbers for corrections and diagnostics.
            if not any(cell.strip() for cell in cells):
                continue
            if len(answer) >= MAX_CSV_ROWS:
                raise ValueError("CSV_TOO_MANY_ROWS")
            if len(cells) != len(names):
                answer.append((number, {"_shape": "INVALID_COLUMN_COUNT"}))
                continue
            row = {name: cell for name, cell in zip(names, cells, strict=True) if name}
            correction = edits.get(number, {})
            if set(correction) - EDITABLE:
                raise ValueError("INVALID_CORRECTION")
            row.update(correction)
            if native:
                # Only explicit software labels identify a vendor.
                # Other labels still require an explicit vendor; never infer from a model.
                os_label = " ".join(row.get("product", "").casefold().split())
                if os_label in {"fortigate", "fortios"}:
                    row.setdefault("vendor", "fortinet")
                    if inventory_vendor(row["vendor"]) == "fortinet":
                        row["product"] = "fortios"
                row.setdefault("vendor", "cisco" if os_label in _EXPLICIT_CISCO_ASA else "")
            if inventory_vendor(row.get("vendor", "").strip()) == "cisco":
                os_label = " ".join(row.get("product", "").casefold().split())
                if os_label in _EXPLICIT_CISCO_ASA:
                    row["product"] = "asa"
                    if "version" in row:
                        row["version"] = _asa_csv_version(row["version"])
            answer.append((number, row))
    except csv.Error as exc:
        raise ValueError("INVALID_CSV") from exc
    if not answer or set(edits) - {number for number, _ in answer}:
        raise ValueError("INVALID_CSV")
    return answer


def _invalid_asset_field(asset: AssetInput) -> str:
    """Locate a rejected value for presentation without changing validation or approval."""
    try:
        _validate_hostname(asset.hostname)
    except ValueError:
        return "hostname"
    try:
        _validate_external_id(asset.external_id)
    except ValueError:
        return "external_id"
    for field, limit in (("vendor", 40), ("product", 80), ("version", 80), ("platform", 40), ("edition", 80)):
        value = getattr(asset, field)
        if value is not None and (not 1 <= len(value) <= limit or value != value.strip()):
            return field
    return "model"


def require_directory_import(
    conn: Connection, principal: TrustedPrincipal, *, pilot_import: bool, lock: bool = False,
) -> bool:
    """Return whether a global Operator or Technician can use the full directory."""
    role = directory_role(conn, principal, lock=lock)
    if role in {"admin", "analyst"}:
        return True
    if role == "viewer" or not pilot_import:
        raise PermissionError("multi-customer imports require a global Operator or Technician grant")
    return False


def _resolve(
    conn: Connection, principal: TrustedPrincipal, csv_text: str,
    links: dict[str, UUID], edits: dict[int, dict[str, str]], *, lock: bool = False,
    pilot_import: bool = False, update_existing_rows: frozenset[int] = frozenset(),
    retained_update_keys: dict[int, str] | None = None,
) -> Plan:
    full_directory = require_directory_import(conn, principal, pilot_import=pilot_import, lock=lock)
    raw = _parse(csv_text, edits)
    retained_keys = retained_update_keys or {}
    if (update_existing_rows | retained_keys.keys()) - {number for number, _ in raw}:
        raise ValueError("INVALID_UPDATE_SELECTION")
    set_directory_scope(conn, principal)
    query = select(Tenant.id, Tenant.name, Tenant.customer_code, Tenant.cmdb_id, Tenant.retired_at).where(
        Tenant.deleted_at.is_(None),
    ).order_by(Tenant.id)
    if not full_directory:
        grants = select(PrincipalGrant.tenant_id).where(
            PrincipalGrant.principal_id == principal.id, PrincipalGrant.role == "admin",
        )
        query = query.where((Tenant.id.in_(grants)) | (Tenant.pilot_imported_by == principal.id))
    directory = conn.execute(query.limit(MAX_OPTIONS + 1)).all()
    if len(directory) > MAX_OPTIONS:
        raise ValueError("CUSTOMER_DIRECTORY_LIMIT")
    by_id = {row.id: row for row in directory}
    by_code = {row.customer_code: row for row in directory if row.customer_code}
    by_cmdb = {row.cmdb_id: row for row in directory if row.cmdb_id}
    if set(links.values()) - by_id.keys():
        raise PermissionError("invalid customer link")

    normalized: list[tuple[int, dict[str, str], str | None, str | None, str | None]] = []
    code_pairs: dict[str, set[str]] = {}
    id_pairs: dict[str, set[str]] = {}
    ref_names: dict[tuple[str | None, str | None], set[str]] = {}
    source_ids: dict[int, UUID] = {}
    source_names: dict[UUID, set[str]] = {}
    for number, row in raw:
        try:
            code = customer_code_value(row.get("customer_code"))
            cmdb = cmdb_id_value(row.get("customer_cmdb_id"))
            if source_token := row.get(SOURCE_CUSTOMER_FIELD):
                if code or cmdb:
                    raise ValueError("CUSTOMER_REFERENCES_CONFLICT")
                try:
                    parsed_source_id = UUID(source_token)
                except ValueError as exc:
                    raise ValueError("INVALID_SOURCE_CUSTOMER_ID") from exc
                if parsed_source_id == NIL or str(parsed_source_id) != source_token:
                    raise ValueError("INVALID_SOURCE_CUSTOMER_ID")
                source_ids[number] = parsed_source_id
                if name := row.get("customer_name"):
                    source_names.setdefault(parsed_source_id, set()).add(name)
        except ValueError as exc:
            normalized.append((number, row, None, None, str(exc)))
            continue
        if code and cmdb:
            code_pairs.setdefault(code, set()).add(cmdb)
            id_pairs.setdefault(cmdb, set()).add(code)
        if name := row.get("customer_name"):
            ref_names.setdefault((code, cmdb), set()).add(name)
        normalized.append((number, row, code, cmdb, row.get("_shape")))

    # Complementary references within the same file denote one customer only
    # when the file contains one explicit, unambiguous code/ID pairing.
    linked_refs = []
    for number, row, code, cmdb, issue in normalized:
        if code and not cmdb and len(code_pairs.get(code, ())) == 1:
            cmdb = next(iter(code_pairs[code]))
        if cmdb and not code and len(id_pairs.get(cmdb, ())) == 1:
            code = next(iter(id_pairs[cmdb]))
        if name := row.get("customer_name"):
            ref_names.setdefault((code, cmdb), set()).add(name)
        linked_refs.append((number, row, code, cmdb, issue))

    payload_rows = []
    review_destinations: list[tuple[str, str | None]] = []
    rejected_fields: dict[int, str] = {}
    current_observations: dict[int, ExistingDevice] = {}
    accepted = []
    customer_proposals: dict[str, tuple[str, str | None, str | None]] = {}
    site_proposals: dict[str, tuple[str, str | None]] = {}
    unresolved = {}
    destination_sites: dict[tuple[UUID, str, str | None], tuple[UUID | None, str | None]] = {}
    existing_devices: dict[tuple[UUID, UUID, str], list[ExistingDevice]] = {}
    existing_ids: dict[tuple[UUID, str], UUID] = {}
    loaded_devices: set[UUID] = set()
    seen_hosts: Counter[tuple[str, UUID | str | None, str]] = Counter()
    seen_ids: Counter[tuple[str, str]] = Counter()
    file_keys: dict[int, tuple[tuple[str, UUID | str | None, str], tuple[str, str] | None]] = {}
    approval_keys: dict[int, str] = {}
    retained_updates = set()
    for number, row, code, cmdb, issue in linked_refs:
        name, raw_site = row.get("customer_name", ""), row.get("site_name", "")
        site_name, site_code = raw_site, None
        if not issue:
            try:
                if SOURCE_CUSTOMER_FIELD in row:
                    # Portable exports carry the recorded name and code separately.
                    site_name, site_code = raw_site, _site_code(row.get("site_code"))
                else:
                    site_name, site_code = split_site_identity(raw_site, row.get("site_code"))
            except ValueError as exc:
                issue = ("SITE_REFERENCE_CONFLICT" if str(exc) == "SITE_REFERENCE_CONFLICT"
                         else "INVALID_SITE_CODE")
        source_id = source_ids.get(number)
        reference = key_for("beacon-source-customer", str(source_id)) if source_id else key_for(code, cmdb)
        names = source_names.get(source_id, set()) if source_id else ref_names.get((code, cmdb), set())
        cid = by_code.get(code)
        iid = by_cmdb.get(cmdb)
        found = cid or iid or (by_id.get(source_id) if source_id else None)
        key = site_key = None
        site_id = None
        tenant = None
        existing_for_update = None
        observed = None
        if not issue and not (code or cmdb or source_id):
            issue = "CUSTOMER_REFERENCE_REQUIRED"
        if not issue and (len(code_pairs.get(code or "", ())) > 1 or len(id_pairs.get(cmdb or "", ())) > 1):
            issue = "CUSTOMER_REFERENCES_CONFLICT"
        if not issue and cid and iid and cid.id != iid.id:
            issue = "CUSTOMER_REFERENCES_CONFLICT"
        if not issue:
            linked = by_id.get(links.get(reference))
            if linked and found and linked.id != found.id:
                issue = "CUSTOMER_REFERENCES_CONFLICT"
            elif linked and ((code and linked.customer_code not in (code, None)) or
                             (cmdb and linked.cmdb_id not in (cmdb, None))):
                issue = "CUSTOMER_REFERENCES_CONFLICT"
            elif linked:
                found = linked
            elif source_id and found and (len(names) != 1 or found.name not in names):
                issue = "CUSTOMER_REFERENCE_NEEDS_REVIEW"
            elif found and ((code and not cid) or (cmdb and not iid)):
                issue = "CUSTOMER_REFERENCE_NEEDS_REVIEW"
            elif not found:
                if len(names) == 1:
                    name = next(iter(names))
                    try:
                        validate_name(name)
                        # A portable source ID groups rows, not a new CMDB ID. Never
                        # silently reconcile a foreign source ID by customer name.
                        if source_id and any(x.name.casefold() == name.casefold() for x in directory):
                            issue = "CUSTOMER_REFERENCE_NEEDS_REVIEW"
                        else:
                            key = reference
                    except ValueError:
                        issue = "CUSTOMER_NAME_REQUIRED"
                else:
                    issue = "CUSTOMER_NAME_REQUIRED"
        if issue in {"CUSTOMER_NAME_REQUIRED", "CUSTOMER_REFERENCE_NEEDS_REVIEW"} or key:
            unresolved[reference] = {"key": reference, "name": name, "code": code, "cmdb_id": cmdb}
        if found:
            if found.retired_at is not None:
                issue = issue or "CUSTOMER_DECOMMISSIONED"
            tenant = found.id
            label = f"{found.customer_code} ({found.name})" if found.customer_code else found.name
        else:
            label = f"{code} ({name})" if code and name else code or name or cmdb or ""
        raw_asset = {field: row.get(field, "") for field in FIELDS[4:]}
        # A missing observation is not a version. Store the existing unknown
        # marker; keep unrecognized non-empty values blocked for correction.
        if raw_asset["version"].strip().casefold() in {"", "unknown", "n/a", "not specified"}:
            raw_asset["version"] = "UNKNOWN"
        if not issue:
            try:
                validate_name(site_name)
                if any(value.lstrip().startswith(("=", "+", "-", "@"))
                       for value in (site_name, name, *raw_asset.values())):
                    raise ValueError("FORMULA_LIKE_VALUE")
            except ValueError as exc:
                issue = "INVALID_SITE_NAME" if str(exc) == "INVALID_NAME" else str(exc)
        asset = AssetInput(
            NIL, raw_asset["hostname"].lower(), inventory_vendor(csv_vendor(raw_asset["vendor"])),
            inventory_product(csv_vendor(raw_asset["vendor"]), raw_asset["product"]), raw_asset["version"],
            raw_asset["platform"] or None, raw_asset["edition"] or None, raw_asset["model"] or None,
            external_id=raw_asset["external_id"] or None,
        )
        if not issue:
            try:
                _validate_asset(asset)
                if asset.model:
                    from beacon.device_models import normalize_model

                    normalize_model(asset.model)
                # Unsupported models belong in inventory; the matcher still decides
                # whether an exact model is necessary for an assessment.
                if asset.vendor == "microsoft":
                    from beacon.windows import PRODUCTS, build_number

                    observed = datetime.fromisoformat(raw_asset["observed_at"])
                    if (observed.tzinfo is None or observed > datetime.now(UTC)
                            or not asset.external_id or asset.model or asset.product not in PRODUCTS
                            or asset.platform != "x64 LTSC" or asset.edition not in {"Standard", "Datacenter"}
                            or not build_number(asset.version, asset.product)):
                        issue = "INVALID_ASSET_FIELD"
                elif warnings := assessment_warnings(
                    [(number, replace(asset, product=raw_asset["product"]))],
                    allow_unknown_version=True, require_supported_model=False,
                ):
                    issue = warnings[0].code
                elif SOURCE_CUSTOMER_FIELD in row and raw_asset["observed_at"]:
                    # Portable exports carry the original observation. Do not mark an
                    # old observation as newly verified merely because it was imported.
                    try:
                        observed = datetime.fromisoformat(raw_asset["observed_at"])
                        if observed.tzinfo is None or observed > datetime.now(UTC):
                            raise ValueError("invalid observation time")
                    except ValueError:
                        issue = "INVALID_OBSERVATION_TIME"
            except ValueError:
                issue = "INVALID_ASSET_FIELD"
                rejected_fields[number] = _invalid_asset_field(asset)
        if not issue and tenant is not None:
            authorize(conn, principal, tenant, write=True)
            signed = (tenant, raw_site, site_code)
            if signed not in destination_sites:
                matches: list[ColumnElement[bool]] = [Site.name.in_((site_name, raw_site))]
                if site_code:
                    matches.append(Site.site_code == site_code)
                site_query = select(Site.id, Site.retired_at, Site.site_code).where(
                    Site.tenant_id == tenant, or_(*matches),
                )
                if lock:
                    site_query = site_query.with_for_update()
                found_sites = conn.execute(site_query).all()
                if len(found_sites) > 1 or (found_sites and site_code
                    and found_sites[0].site_code not in (None, site_code)):
                    destination_sites[signed] = (None, "SITE_REFERENCE_CONFLICT")
                elif found_sites and found_sites[0].retired_at is not None:
                    destination_sites[signed] = (None, "SITE_DECOMMISSIONED")
                else:
                    destination_sites[signed] = (found_sites[0].id if found_sites else None, None)
            site_id, site_issue = destination_sites[signed]
            issue = issue or site_issue
            # Query only identities actually present in this upload, not the whole inventory.
            if tenant not in loaded_devices:
                matching_hosts = {r.get("hostname", "").lower() for _, r in raw}
                matching_ids = {r["external_id"] for _, r in raw if r.get("external_id")}
                query_assets = select(
                    Asset.id, Asset.site_id, Asset.hostname, Asset.external_id, Asset.vendor, Asset.product,
                    Asset.version, Asset.platform, Asset.edition, Asset.model, Asset.retired_at,
                    Asset.last_verified_at,
                ).where(
                    Asset.tenant_id == tenant,
                    (Asset.hostname.in_(matching_hosts)) | (Asset.external_id.in_(matching_ids)),
                ).order_by(Asset.id)
                if lock and update_existing_rows:
                    query_assets = query_assets.with_for_update()
                for existing in conn.execute(query_assets).mappings():
                    device = ExistingDevice(**existing)
                    existing_devices.setdefault((tenant, device.site_id, device.hostname), []).append(device)
                    if device.external_id is not None:
                        existing_ids[(tenant, device.external_id)] = device.id
                loaded_devices.add(tenant)
        if not issue and site_id is None:
            site_key = key_for(str(tenant) if tenant else key, site_code, site_name)
        group = str(tenant) if tenant is not None else reference
        if not issue:
            host_key = (group, site_id or site_key, asset.hostname)
            id_key = (group, asset.external_id) if asset.external_id else None
            seen_hosts[host_key] += 1
            if id_key is not None:
                seen_ids[id_key] += 1
            file_keys[number] = (host_key, id_key)
            if tenant is not None:
                exact = existing_devices.get((tenant, site_id, asset.hostname), []) if site_id else []
                other_id = existing_ids.get((tenant, asset.external_id)) if asset.external_id else None
                if exact or other_id:
                    if (len(exact) == 1 and (other_id is None or other_id == exact[0].id)
                        and exact[0].accepts(asset)
                        and (observed is None or (observed > exact[0].last_verified_at
                             and exact[0].edition == asset.edition and exact[0].platform == asset.platform))):
                        existing_for_update = exact[0]
                        approval_keys[number] = existing_for_update.approval_key(asset)
                        if retained_keys.get(number) == approval_keys[number]:
                            retained_updates.add(number)
                    if existing_for_update is None or (
                        number not in update_existing_rows and number not in retained_updates
                    ):
                        issue = "DEVICE_ALREADY_EXISTS"
            if number in update_existing_rows and existing_for_update is None and issue is None:
                issue = "INVALID_UPDATE_SELECTION"
        output = {"row": number, **raw_asset, "customer": label, "site": site_name, "site_code": site_code,
                  "issue": issue, "new_customer": key if not issue else None,
                  "new_site": site_key if not issue else None,
                  "can_update_existing": existing_for_update is not None,
                  "updating_existing": existing_for_update is not None and (
                      number in update_existing_rows or number in retained_updates)}
        payload_rows.append(output)
        if not lock:
            if existing_for_update is not None:
                current_observations[number] = existing_for_update
            review_key = reference if key or issue in {
                "CUSTOMER_NAME_REQUIRED", "CUSTOMER_REFERENCE_NEEDS_REVIEW",
            } else None
            # The review uses server-resolved identities, never customer names or site IDs.
            # These keys are display-only and do not enter the signed import plan.
            review_group = (
                f"reference:{reference}" if review_key or tenant is None
                else f"customer:{key_for(str(tenant))}"
            )
            review_destinations.append((review_group, review_key))
        if not issue:
            target = Target(tenant, label, key, site_id, site_key, group, existing_for_update, observed)
            accepted.append((target, asset, output))

    for output in payload_rows:
        keys = file_keys.get(cast(int, output["row"]))
        if keys is None:
            continue
        host_key, id_key = keys
        if seen_hosts[host_key] > 1 or id_key is not None and seen_ids[id_key] > 1:
            output.update(issue="DUPLICATE_IN_FILE", new_customer=None, new_site=None,
                          can_update_existing=False, updating_existing=False)

    proposed_names: dict[tuple[str, str], set[object]] = {}
    proposed_codes: dict[tuple[str, str], set[object]] = {}
    for target, _, output in accepted:
        if not target.site_key:
            continue
        proposed_names.setdefault((target.group, str(output["site"])), set()).add(output["site_code"])
        if output["site_code"]:
            proposed_codes.setdefault((target.group, str(output["site_code"])), set()).add(output["site"])
    ready = []
    for target, asset, output in accepted:
        if target.site_key and (
            len(proposed_names.get((target.group, str(output["site"])), ())) > 1
            or len(proposed_codes.get((target.group, str(output["site_code"])), ())) > 1
        ):
            output.update(issue="SITE_REFERENCE_CONFLICT", new_site=None, new_customer=None)
            continue
        if output["issue"] is not None:
            continue
        if target.customer_key:
            cust = unresolved[target.customer_key]
            assert cust["name"] is not None
            customer_proposals[target.customer_key] = (cust["name"], cust["code"], cust["cmdb_id"])
        if target.site_key:
            site_proposals[target.site_key] = (str(output["site"]), cast(str | None, output["site_code"]))
        ready.append((target, asset))
    overview = {
        "rows": payload_rows,
        "customer_proposals": [
            {"key": key, "name": name, "code": code, "cmdb_id": cmdb}
            for key, (name, code, cmdb) in customer_proposals.items()
        ],
        "site_proposals": [
            {"key": key, "name": name, "site_code": site_code, "customer": next(
                t.customer_label for t, _ in ready if t.site_key == key),
             "new_customer": next(t.customer_key for t, _ in ready if t.site_key == key)}
            for key, (name, site_code) in site_proposals.items()
        ],
        "review_customers": list(unresolved.values()),
        "customer_options": [{"id": str(x.id), "name": x.name, "code": x.customer_code} for x in directory],
    }
    selected_updates = {cast(int, output["row"]) for output in payload_rows if output["updating_existing"]}
    effective_updates = update_existing_rows | (retained_updates & selected_updates)
    checksum = hashlib.sha256(json.dumps(
        [csv_text, payload_rows, [asdict(target) for target, _ in ready], sorted(effective_updates)],
        sort_keys=True, default=str, ensure_ascii=False,
    ).encode()).hexdigest()
    if not lock:
        # Keep display-only source values out of the signed plan. The CSV itself is signed.
        for (number, source), item, destination in zip(raw, payload_rows, review_destinations, strict=True):
            item["destination_group"], item["destination_reference"] = destination
            if item["can_update_existing"] and (current := current_observations.get(number)):
                item["existing_version"] = current.version
                item["existing_model"] = current.model
                item["existing_update_key"] = approval_keys[number]
            for field in ("customer_code", "customer_name", "customer_cmdb_id", SOURCE_CUSTOMER_FIELD):
                item[field] = source.get(field, "")
            if not item["site_code"]:
                item["site_code"] = source.get("site_code") or None
            if number in rejected_fields:
                item["issue_field"] = rejected_fields[number]
            elif item["issue"] == "UNSUPPORTED_SOFTWARE_FAMILY":
                vendor = inventory_vendor(csv_vendor(source.get("vendor", "")))
                item["issue_field"] = "product" if vendor in {"cisco", "fortinet", *ARCHIVE} else "vendor"
        overview["template_fields"] = [field for field in FIELDS if field != "customer_cmdb_id"]
    return Plan(
        {**overview, "sha256": checksum}, ready, customer_proposals, site_proposals, full_directory,
        selected_updates,
    )


def preview_directory_csv(
    engine: Engine, principal: TrustedPrincipal, csv_text: str,
    links: dict[str, UUID], edits: dict[int, dict[str, str]], *, pilot_import: bool = False,
    update_existing_rows: frozenset[int] = frozenset(),
    retained_update_keys: dict[int, str] | None = None,
) -> dict[str, object]:
    with engine.begin() as conn:
        return _resolve(
            conn, principal, csv_text, links, edits, pilot_import=pilot_import,
            update_existing_rows=update_existing_rows, retained_update_keys=retained_update_keys,
        ).payload


def commit_directory_csv(
    engine: Engine, principal: TrustedPrincipal, csv_text: str, links: dict[str, UUID],
    edits: dict[int, dict[str, str]], expected: str, approved_customers: set[str], approved_sites: set[str],
    *, pilot_import: bool = False, update_existing_rows: frozenset[int] = frozenset(),
) -> dict[str, int]:
    with engine.connect().execution_options(isolation_level="SERIALIZABLE") as conn, conn.begin():
        conn.execute(text("SELECT pg_advisory_xact_lock(604154280251713)"))
        if update_existing_rows:
            # Follow write-path lock order: account grant, model catalog, then inventory rows.
            require_directory_import(conn, principal, pilot_import=pilot_import, lock=True)
            from beacon.device_models import lock_catalogue

            lock_catalogue(conn)
        plan = _resolve(
            conn, principal, csv_text, links, edits, lock=True, pilot_import=pilot_import,
            update_existing_rows=update_existing_rows,
        )
        if plan.payload["sha256"] != expected or plan.selected_updates != update_existing_rows:
            raise DirectoryConflict("CSV_STATE_CHANGED")
        if approved_customers - plan.customers.keys() or approved_sites - plan.sites.keys():
            raise ValueError("INVALID_APPROVAL")
        imported = queued = updated = processed_updates = 0
        new_customers: dict[str, UUID] = {}
        from beacon.device_models import recorded_model

        new_sites: dict[str, UUID] = {}
        for target, asset in plan.rows:
            if (target.customer_key and target.customer_key not in approved_customers
                or target.site_key and target.site_key not in approved_sites):
                continue
            tenant = target.customer
            if target.customer_key:
                if target.customer_key not in new_customers:
                    new_customers[target.customer_key] = insert_customer(
                        conn, principal, *plan.customers[target.customer_key],
                        pilot_import=pilot_import and not plan.full_directory,
                    )
                tenant = new_customers[target.customer_key]
            if tenant is None:
                raise ValueError("CUSTOMER_REFERENCE_REQUIRED")
            scope = authorize(conn, principal, tenant, write=True)
            if not plan.full_directory and scope.role != "admin" and not (pilot_import and conn.scalar(
                select(Tenant.id).where(Tenant.id == tenant, Tenant.pilot_imported_by == principal.id),
            )):
                raise PermissionError("customer administration requires an admin grant")
            site = target.site
            if target.site_key:
                if target.site_key not in new_sites:
                    site = uuid4()
                    name, site_code = plan.sites[target.site_key]
                    conn.execute(insert(Site).values(
                        tenant_id=tenant, id=site, name=name, site_code=site_code,
                    ))
                    record_audit(conn, tenant, principal.id, "SITE_CREATED", site)
                    new_sites[target.site_key] = site
                site = new_sites[target.site_key]
            if site is None:
                raise ValueError("SITE_REQUIRED")
            existing = target.existing
            if existing is not None:
                processed_updates += 1
                version = asset.version if asset.version != "UNKNOWN" else existing.version
                model = asset.model if asset.model is not None else existing.model
                if not target.observed and version == existing.version and model == existing.model:
                    continue
                edit_asset_identity(
                    engine, principal, tenant, existing.id, existing.hostname, site, existing.hostname, site,
                    software_version=(existing.version, version),
                    model=(existing.model, model) if model != existing.model else None,
                    _connection=conn,
                )
                if target.observed:
                    conn.execute(update(Asset).where(
                        Asset.tenant_id == tenant, Asset.id == existing.id,
                    ).values(last_verified_at=target.observed))
                stored = conn.execute(select(Asset.version, Asset.model).where(
                    Asset.tenant_id == tenant, Asset.id == existing.id,
                )).one()
                if (stored.version, stored.model) != (existing.version, existing.model):
                    updated += 1
                continue
            asset_id = uuid4()
            data = asdict(asset)
            data["site_id"] = site
            if asset.model:
                recorded_model(conn, asset.vendor, asset.product, asset.model)
            conn.execute(insert(Asset).values(
                tenant_id=tenant, id=asset_id, last_verified_at=target.observed or datetime.now(UTC), **data,
            ))
            queued += enqueue_asset_evaluations(
                conn, tenant, asset_id, asset.vendor, budget=INITIAL_CSV_JOBS - queued,
            )
            record_audit(conn, tenant, principal.id, "ASSET_CREATED", asset_id)
            imported += 1
        if imported == 0 and processed_updates == 0:
            raise ValueError("NO_READY_ROWS")
        response = {"imported_count": imported, "customers_created": len(new_customers),
                    "sites_created": len(new_sites)}
        if updated:
            response["updated_count"] = updated
        return response
