"""Tenant-owned positive/unknown findings tied to exact advisory revisions."""

from __future__ import annotations

import hashlib
import json
import re
from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, date, datetime
from itertools import count
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, Connection, Engine, case, func, literal, or_, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.sql.selectable import ScalarSelect

from beacon import cvelist
from beacon import direct_vendor_evidence as direct
from beacon.advisory_dates import ADVISORY_DATE_SORTS
from beacon.advisory_metadata import (
    SEVERITY_RANK,
    advisory_severity,
    affected_product_names,
    cvrf_affected_versions,
    fortinet_affected_versions,
)
from beacon.advisory_revisions import advisory_revision_order
from beacon.advisory_routine import routine_csaf_revision
from beacon.cisco_firewall import (
    CISCO_FIREWALL_MATCHER_REVISION,
    FIREWALL_PRODUCTS,
    REVIEWED_ASA_POSITIVES,
    asa_5500x_final_train,
    firewall_hardware,
)
from beacon.cisco_first_fixed import Scope as CiscoFixScope
from beacon.cisco_first_fixed import display_fix
from beacon.cisco_fix_reference import incompatible_asa_fix_reference, load_first_fixed_reference
from beacon.cisco_ios import CISCO_IOS_MATCHER_REVISION, EXPANDED_XE_SCOPES, UPDATED_XE_SCOPES
from beacon.cisco_ise import reviewed_ise
from beacon.cisco_lifecycle import Lifecycle, above_last_train
from beacon.cisco_matching import (
    CISCO_IOS_XE_MATCHER_REVISION,
    CISCO_REVISION_REVIEW_REASONS,
    REVIEWED_ASA_HARDENING,
    CiscoMetadata,
    cisco_affected_version_groups,
    cisco_catalog_metadata,
    cisco_finding_metadata,
    cisco_matched_cve_indices,
    cisco_matched_cvss,
    evaluate_cisco,
    ios_xe_release,
    reviewed_cisco_asaftd_revision,
)
from beacon.csaf import FORTINET_PARSER_REVISION, normalize_csaf
from beacon.cvrf import CVRF_URL_PREFIX, CvrfAdvisory, normalize_cvrf
from beacon.db import (
    AdvisoryRevision,
    Asset,
    AssetObservation,
    EvaluationHistory,
    Finding,
    KevSnapshot,
    NotificationOutbox,
    Site,
    Tenant,
)
from beacon.descriptions import complete_vendor_ratings, descriptions_for_revisions, ratings_for_revisions
from beacon.finding_assignments import assigned_to, assignment_projection
from beacon.fix_versions import VERIFIED_RELEASE_FIX
from beacon.fortinet import INSTALLED_PRODUCT_ALIASES, Version
from beacon.fortios_releases import OBSERVED, verified
from beacon.inventory import (
    TrustedPrincipal,
    authorize,
    effective_team,
    team_projection,
    team_scope_conditions,
)
from beacon.kev_db import matched_kev_entries
from beacon.matching import (
    DOCUMENTED_FORTIOS_FIX,
    FORTIANALYZER_VERIFIED_BUILDS,
    FORTISWITCH_VERIFIED_BUILDS,
    NO_FORTIOS_STATUS_REASON,
    OUTSIDE_PRODUCT_SCOPE_PREFIX,
    Applicability,
    AssetSoftware,
    documented_fortinet_floor,
    evaluate_csaf,
    evaluate_cvrf,
    fortinet_first_fixed,
    redundant_fortianalyzer_platform,
    reviewed_branch_exclusion,
    reviewed_exposure_check,
    reviewed_firmware_status,
    reviewed_fixed_release_floor,
    reviewed_release_floor_applies,
)
from beacon.meraki_matching import MERAKI_MATCHER_REVISION, MERAKI_PRODUCTS
from beacon.msrc import evidence_context
from beacon.product_releases import verified_appliance_build
from beacon.product_scope import eligible_product, has_product_scope, is_indexed_candidate
from beacon.remediation import matched_vendor_guidance_changed, vendor_remediations
from beacon.remediation_actions import vendor_minimum
from beacon.severity import matched_cvss_scores, matched_severity_increased
from beacon.software_identity import inventory_product, inventory_vendor, inventory_vendor_sql
from beacon.source_descriptions import matched_firmware_scopes, matched_impacts, reference_descriptions
from beacon.technician_actions import ActionDevice, ActionFinding, WorkAction
from beacon.windows import WindowsEvidence, verified_covered_update
from beacon.workflow_status import (
    COMPLETED_DECISIONS,
    current_workflow_state,
    decision_bucket,
    latest_workflow_for_assets,
)


def _overview_severity(group: dict[str, object]) -> str | None:
    matched = group.get("matched_severity")
    advisory = group.get("advisory_severity")
    return matched if isinstance(matched, str) else (
        advisory if isinstance(advisory, str) else None)


def _fingerprint(asset: dict[str, object]) -> str:
    fields = {
        key: asset[key] for key in ("vendor", "product", "version", "platform", "edition", "model")
    }
    vendor = inventory_vendor(cast(str, asset["vendor"]))
    product = inventory_product(vendor, cast(str, asset["product"]))
    if vendor == "fortinet":
        fields["parser_revision"] = FORTINET_PARSER_REVISION
        old_product = cast(str, asset["product"])
        if product != INSTALLED_PRODUCT_ALIASES.get(old_product, old_product):
            fields["comparison_product"] = product
        raw = asset["version"]
        if isinstance(raw, str) and redundant_fortianalyzer_platform(
            product, raw, cast(str | None, asset["platform"]), cast(str | None, asset["edition"]),
            cast(str | None, asset["model"]),
        ):
            fields["platform_projection"] = "fortianalyzer-product-label-v1"
        if product == "fortios" and isinstance(raw, str) and (observed := OBSERVED.fullmatch(raw)):
            if verified(observed[1], observed[2], cast(str | None, asset["model"])):
                fields["verified_build_release"] = observed.groups()
        if (asset["platform"] is None and asset["edition"] is None and isinstance(raw, str)
                and (appliance := verified_appliance_build(product, raw, cast(str | None, asset["model"])))):
            # The existing reconciliation queue detects only newly recognized or
            # lost exact build/model evidence, not unrelated catalog updates.
            fields["verified_build_release"] = appliance
        builds = {
            "fortianalyzer": FORTIANALYZER_VERIFIED_BUILDS,
            "fortiswitch": FORTISWITCH_VERIFIED_BUILDS,
        }.get(product)
        if builds is not None and isinstance(raw, str) and (version := builds.get(raw)) is not None:
            # Recheck only observations whose version interpretation changed.
            fields["verified_build_release"] = (version.major, version.minor, version.patch)
    elif vendor == "cisco" and product == "ise":
        # Findings carry the canonical vendor even when CSV stored "Cisco".
        fields["vendor"] = vendor
        fields["parser_revision"] = "ise-patch-v2"
    elif vendor == "cisco" and product == "aireos":
        fields["parser_revision"] = "aireos-sisf-v1"
    elif vendor == "cisco" and product == "ios":
        fields["parser_revision"] = CISCO_IOS_MATCHER_REVISION
    elif vendor == "cisco" and product == "ios_xe":
        fields["parser_revision"] = CISCO_IOS_XE_MATCHER_REVISION
        raw_version = cast(str, asset["version"])
        release = ios_xe_release(raw_version, cast(str | None, asset["model"]))
        if release is not None and release != raw_version:
            fields["hardware_scope_release"] = release
    elif vendor == "cisco" and product in FIREWALL_PRODUCTS:
        fields["parser_revision"] = CISCO_FIREWALL_MATCHER_REVISION
        model = cast(str | None, asset["model"])
        if model and model.strip().upper() in {"FPR1140", "FPR4110"}:
            fields["resolved_firewall_hardware"] = firewall_hardware(product, model)
        if product == "asa" and asa_5500x_final_train(cast(str | None, asset["model"])) is not None:
            fields["hardware_scope_revision"] = "asa-5500x-model-v1"
    elif vendor == "cisco" and product in MERAKI_PRODUCTS:
        fields["parser_revision"] = MERAKI_MATCHER_REVISION
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _assessment_fingerprint(
    asset: dict[str, object], advisory_id: str, revision: str, *, reason: object = None,
    windows: WindowsEvidence | None = None,
) -> str:
    """Version reviewed evidence separately, without invalidating unrelated inventory findings."""
    base = _fingerprint(asset)
    vendor = inventory_vendor(cast(str, asset["vendor"]))
    product = inventory_product(vendor, cast(str, asset["product"]))
    if cvelist.CVE_ID.fullmatch(advisory_id) and vendor != "microsoft":
        revision_tag = cvelist.assessment_revision(vendor, product)
        if vendor in direct.VENDORS:
            revision_tag += ":direct-authority-v1"
        elif vendor == "mikrotik":
            revision_tag += ":routeros-v1"
        return hashlib.sha256(f"{base}:{revision_tag}".encode()).hexdigest()
    if vendor in direct.VENDORS:
        return hashlib.sha256(f"{base}:{direct.matcher_revision(vendor)}".encode()).hexdigest()
    if vendor == "cisco" and product == "ios_xe":
        if advisory_id.casefold() in EXPANDED_XE_SCOPES:
            return hashlib.sha256(f"{base}:xe-model-scope-v2".encode()).hexdigest()
        if advisory_id.casefold() in UPDATED_XE_SCOPES:
            return hashlib.sha256(f"{base}:xe-model-scope-v1".encode()).hexdigest()
    if vendor == "microsoft":
        evidence = windows or WindowsEvidence.from_catalog({})
        token = evidence.fingerprint(product, cast(str, asset["version"]), reason)
        return hashlib.sha256(f"{base}:{token}".encode()).hexdigest()
    if (
        vendor == "cisco"
        and product in FIREWALL_PRODUCTS
        and reviewed_cisco_asaftd_revision(advisory_id, revision)
    ):
        # Do not stale existing affected findings and technician decisions for an added fix proof.
        # A newly imported vendor fix reference can change UNKNOWN to a verified
        # fix without changing the primary advisory or the inventory.
        if product == "asa" and reason == VERIFIED_RELEASE_FIX:
            variant = "v3"
        elif (product == "asa"
              and reason == "no explicit affected status for this Cisco Secure Firewall version and model"):
            variant = "v2"
        else:
            variant = "v1"
        return hashlib.sha256(f"{base}:reviewed-cisco-asaftd-{variant}".encode()).hexdigest()
    if vendor == "cisco" and product == "asa" and (advisory_id, revision) in REVIEWED_ASA_POSITIVES:
        return hashlib.sha256(f"{base}:reviewed-cisco-asa-positive-v1".encode()).hexdigest()
    if vendor == "cisco" and product == "asa" and (advisory_id, revision) == REVIEWED_ASA_HARDENING:
        return hashlib.sha256(f"{base}:reviewed-cisco-asa-hardening-v1".encode()).hexdigest()
    action = reviewed_exposure_check(advisory_id, revision, product) if vendor == "fortinet" else None
    if vendor == "fortinet" and reviewed_branch_exclusion(advisory_id, revision, AssetSoftware(
        product, cast(str, asset["version"]), cast(str | None, asset["platform"]),
        cast(str | None, asset["edition"]), cast(str | None, asset["model"]),
    )):
        return hashlib.sha256(f"{base}:reviewed-fortios-branch-v1".encode()).hexdigest()
    if vendor == "fortinet" and reviewed_firmware_status(advisory_id, revision, product):
        return hashlib.sha256(f"{base}:reviewed-firmware-v1:{action or ''}".encode()).hexdigest()
    if vendor == "fortinet" and reviewed_release_floor_applies(
        advisory_id, revision, product, cast(str, asset["version"]), cast(str | None, asset["model"]),
    ):
        return hashlib.sha256(f"{base}:reviewed-fix-floor-v1".encode()).hexdigest()
    if reason == DOCUMENTED_FORTIOS_FIX:
        return hashlib.sha256(f"{base}:documented-fortios-fix-v1".encode()).hexdigest()
    if reason == VERIFIED_RELEASE_FIX:
        return hashlib.sha256(f"{base}:vendor-release-fix-v1".encode()).hexdigest()
    if action is None:
        return base
    return hashlib.sha256(f"{base}:reviewed-exposure-v1:{action}".encode()).hexdigest()


def _latest_revision_hash() -> ScalarSelect[str]:
    return select(AdvisoryRevision.content_sha256).where(
        AdvisoryRevision.vendor == Finding.vendor,
        AdvisoryRevision.vendor_advisory_id == Finding.vendor_advisory_id,
    ).order_by(
        *advisory_revision_order(),
    ).limit(1).correlate(Finding).scalar_subquery()


def _outside_current_product_scope() -> ColumnElement[bool]:
    """Hide unsupported source-only rows, not device uncertainty or proved outcomes."""
    latest = _latest_revision_hash()
    indexed_outside = ~eligible_product(Finding.vendor, Finding.vendor_advisory_id, latest, Asset.product)
    verified_outside = (
        (Finding.vendor == "fortinet")
        & (inventory_vendor_sql(Asset.vendor) == "fortinet")
        & (Finding.match_state == "UNKNOWN")
        & (Finding.reason == literal(OUTSIDE_PRODUCT_SCOPE_PREFIX) + Asset.product)
        & Asset.platform.is_(None)
        & Asset.edition.is_(None)
        & (Finding.latest_revision_sha256 == latest)
    ).is_(True)
    source_only = (
        (Finding.vendor == "cisco")
        & Finding.reason.in_(CISCO_REVISION_REVIEW_REASONS)
        & ~has_product_scope(Finding.vendor, Finding.vendor_advisory_id, latest)
    )
    return (Finding.match_state == "UNKNOWN") & (indexed_outside | verified_outside | source_only)


def evaluate_asset(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    asset_id: UUID, vendor: str, advisory_id: str, *, require_candidate: bool = False,
) -> dict[str, object]:
    """Evaluate latest available revision in one authorized transaction."""
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        asset_row = connection.execute(select(
            Asset.id, Asset.vendor, Asset.product, Asset.version, Asset.platform,
            Asset.edition, Asset.model, Asset.retired_at,
        ).where(Asset.tenant_id == scope.tenant_id, Asset.id == asset_id)
            .with_for_update()).mappings().one_or_none()
        if asset_row is None:
            raise LookupError("asset not found in authorized tenant")
        if asset_row.retired_at is not None:
            if require_candidate:
                return {"skipped_scope": True}
            raise LookupError("asset is retired")
        asset = dict(asset_row)
        if inventory_vendor(cast(str, asset["vendor"])) != vendor:
            raise ValueError("asset/advisory vendor mismatch")
        revision = connection.execute(select(
            AdvisoryRevision.content_sha256, AdvisoryRevision.raw_evidence,
            AdvisoryRevision.source_url, AdvisoryRevision.parse_status,
        ).where(
            AdvisoryRevision.vendor == vendor,
            AdvisoryRevision.vendor_advisory_id == advisory_id,
        ).order_by(
            *advisory_revision_order()
        ).limit(1)).mappings().one_or_none()
        if revision is None:
            raise LookupError("advisory revision not found")
        revision_hash = cast(str, revision["content_sha256"])
        if require_candidate and not is_indexed_candidate(
            connection, vendor, advisory_id, revision_hash, cast(str, asset["product"]),
        ):
            return {"skipped_scope": True}
        windows_context = evidence_context(connection, vendor == "microsoft", freshness=False)
        if revision["parse_status"] == "INCOMPLETE" and cvelist.is_cvelist(revision["source_url"]):
            result = cvelist.evaluate(cvelist.parse(revision["raw_evidence"], revision["source_url"]), vendor,
                AssetSoftware(asset_row.product, asset_row.version, asset_row.platform,
                              asset_row.edition, asset_row.model))
        elif revision["parse_status"] == "INCOMPLETE" and direct.is_source(vendor, revision["source_url"]):
            result = direct.evaluate(vendor, revision["raw_evidence"], revision["source_url"],
                AssetSoftware(asset_row.product, asset_row.version, asset_row.platform,
                              asset_row.edition, asset_row.model),
                expected_digest=revision_hash, expected_id=advisory_id)
        elif revision["parse_status"] == "INCOMPLETE" and vendor == "fortinet":
            software = AssetSoftware(
                cast(str, asset["product"]), cast(str, asset["version"]),
                cast(str | None, asset["platform"]), cast(str | None, asset["edition"]),
                cast(str | None, asset["model"]),
            )
            source_url = cast(str, revision["source_url"])
            evaluate = evaluate_cvrf if source_url.startswith(CVRF_URL_PREFIX) else evaluate_csaf
            result = evaluate(cast(bytes, revision["raw_evidence"]), source_url, software)
        elif vendor == "microsoft" and revision["parse_status"] == "INCOMPLETE":
            from beacon.windows import evaluate_windows

            result = evaluate_windows(revision["raw_evidence"], AssetSoftware(
                asset_row.product, asset_row.version, asset_row.platform, asset_row.edition,
            ), windows_context.releases)
        elif revision["parse_status"] == "INCOMPLETE" and vendor == "cisco":
            software = AssetSoftware(
                cast(str, asset["product"]), cast(str, asset["version"]),
                cast(str | None, asset["platform"]), cast(str | None, asset["edition"]),
                cast(str | None, asset["model"]),
            )
            raw = cast(bytes, revision["raw_evidence"])
            reference = (load_first_fixed_reference(connection, cisco_finding_metadata(raw, advisory_id))
                         if inventory_product("cisco", software.product) == "asa" else None)
            result = evaluate_cisco(raw, software, reference=reference)
        else:
            result = Applicability(
                "UNKNOWN", "UNKNOWN", advisory_id, revision_hash, (),
                "unsupported vendor or source parse failure",
            )
        fingerprint = _assessment_fingerprint(asset, advisory_id, revision_hash, reason=result.reason,
                                              windows=windows_context)
        previous = connection.execute(select(
            Finding.match_state, Finding.latest_revision_sha256,
            Finding.latest_asset_fingerprint, Finding.evidence_pointers,
        ).where(
            Finding.tenant_id == scope.tenant_id, Finding.asset_id == asset_id,
            Finding.vendor == vendor, Finding.vendor_advisory_id == advisory_id,
        ).with_for_update()).mappings().one_or_none()
        previous_state = previous["match_state"] if previous else None
        severity_escalated = False
        vendor_guidance_changed = False
        if (vendor == "fortinet" and result.state == "AFFECTED"
            and previous_state == "AFFECTED" and previous
            and previous["latest_revision_sha256"] != revision_hash
            and not cvelist.is_cvelist(revision["source_url"])):
            old_revision = connection.execute(select(
                AdvisoryRevision.raw_evidence, AdvisoryRevision.source_url,
            ).where(
                AdvisoryRevision.vendor == vendor,
                AdvisoryRevision.vendor_advisory_id == advisory_id,
                AdvisoryRevision.content_sha256 == previous["latest_revision_sha256"],
            )).mappings().one_or_none()
            if old_revision is not None:
                try:
                    old_normalized = normalize_csaf(
                        cast(bytes, old_revision["raw_evidence"]),
                        cast(str, old_revision["source_url"]),
                    )
                    new_normalized = normalize_csaf(
                        cast(bytes, revision["raw_evidence"]),
                        cast(str, revision["source_url"]),
                    )
                    old_entries = cast(list[dict[str, object]], old_normalized["entries"])
                    new_entries = cast(list[dict[str, object]], new_normalized["entries"])
                    severity_escalated = matched_severity_increased(
                        old_entries, cast(list[str], previous["evidence_pointers"]),
                        new_entries, list(result.evidence_pointers),
                        inventory_product(vendor, cast(str, asset["product"])),
                        cast(str | None, asset["platform"]),
                    )
                    vendor_guidance_changed = matched_vendor_guidance_changed(
                        old_normalized, cast(list[str], previous["evidence_pointers"]),
                        new_normalized, list(result.evidence_pointers),
                        inventory_product(vendor, cast(str, asset["product"])),
                        cast(str | None, asset["platform"]),
                    )
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    pass
        completed_prior_decision = False
        routine_revision = False
        if (result.state == "AFFECTED" and previous_state == "AFFECTED" and previous
            and previous["latest_revision_sha256"] != revision_hash
            and previous["latest_asset_fingerprint"] == fingerprint):
            prior_raw = connection.scalar(select(AdvisoryRevision.raw_evidence).where(
                AdvisoryRevision.vendor == vendor, AdvisoryRevision.vendor_advisory_id == advisory_id,
                AdvisoryRevision.content_sha256 == previous["latest_revision_sha256"],
            ))
            if prior_raw is not None:
                routine_revision = routine_csaf_revision(prior_raw, revision["raw_evidence"])
        if (not routine_revision and result.state == "AFFECTED" and previous_state == "AFFECTED" and previous
            and (previous["latest_revision_sha256"] != revision_hash
                 or previous["latest_asset_fingerprint"] != fingerprint)):
            latest_event = latest_workflow_for_assets(connection, scope.tenant_id, {asset_id}).get(
                (asset_id, vendor, advisory_id),
            )
            completed_prior_decision = current_workflow_state(
                latest_event,
                cast(str, previous["latest_revision_sha256"]),
                cast(str, previous["latest_asset_fingerprint"]), False,
                datetime.now(UTC),
            ) in COMPLETED_DECISIONS
        now = func.now()
        finding_values = {
            "tenant_id": scope.tenant_id,
            "asset_id": asset_id,
            "vendor": vendor,
            "vendor_advisory_id": advisory_id,
            "latest_revision_sha256": revision_hash,
            "latest_asset_fingerprint": fingerprint,
            "match_state": result.state,
            "exposure_state": result.exposure,
            "reason": result.reason,
            "evidence_pointers": list(result.evidence_pointers),
            "evaluated_at": now,
        }
        statement = insert(Finding).values(**finding_values)
        connection.execute(statement.on_conflict_do_update(
            index_elements=["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            set_={key: value for key, value in finding_values.items() if key not in {
                "tenant_id", "asset_id", "vendor", "vendor_advisory_id"
            }},
            where=or_(
                Finding.latest_revision_sha256 != revision_hash,
                Finding.latest_asset_fingerprint != fingerprint,
            ),
        ))
        inserted = connection.execute(insert(EvaluationHistory).values(
            tenant_id=scope.tenant_id, id=uuid4(), asset_id=asset_id, vendor=vendor,
            vendor_advisory_id=advisory_id, revision_sha256=revision_hash,
            asset_fingerprint=fingerprint, match_state=result.state,
            exposure_state=result.exposure, reason=result.reason,
            evidence_pointers=list(result.evidence_pointers),
        ).on_conflict_do_nothing(constraint="uq_evaluation_inputs")
        .returning(EvaluationHistory.id)).scalar_one_or_none()
        if result.state == "AFFECTED" and (previous_state != "AFFECTED"
                                           or completed_prior_decision):
            prior_query = select(EvaluationHistory.id).where(
                EvaluationHistory.tenant_id == scope.tenant_id,
                EvaluationHistory.asset_id == asset_id,
                EvaluationHistory.vendor == vendor,
                EvaluationHistory.vendor_advisory_id == advisory_id,
                EvaluationHistory.match_state == "AFFECTED",
            ).limit(1)
            if inserted is not None:
                prior_query = prior_query.where(EvaluationHistory.id != inserted)
            had_prior_affected = connection.scalar(prior_query) is not None
            connection.execute(insert(NotificationOutbox).values(
                tenant_id=scope.tenant_id, id=uuid4(), asset_id=asset_id,
                vendor=vendor, vendor_advisory_id=advisory_id,
                event_type="REOPENED_AFFECTED" if had_prior_affected else "NEW_AFFECTED",
                revision_sha256=revision_hash,
                asset_fingerprint=fingerprint,
                status="PENDING", attempts=0,
            ).on_conflict_do_nothing(constraint="uq_outbox_event_identity"))
        if severity_escalated:
            connection.execute(insert(NotificationOutbox).values(
                tenant_id=scope.tenant_id, id=uuid4(), asset_id=asset_id,
                vendor=vendor, vendor_advisory_id=advisory_id,
                event_type="SEVERITY_ESCALATED", revision_sha256=revision_hash,
                asset_fingerprint=fingerprint, status="PENDING", attempts=0,
            ).on_conflict_do_nothing(constraint="uq_outbox_event_identity"))
        if vendor_guidance_changed:
            connection.execute(insert(NotificationOutbox).values(
                tenant_id=scope.tenant_id, id=uuid4(), asset_id=asset_id,
                vendor=vendor, vendor_advisory_id=advisory_id,
                event_type="VENDOR_GUIDANCE_CHANGED", revision_sha256=revision_hash,
                asset_fingerprint=fingerprint, status="PENDING", attempts=0,
            ).on_conflict_do_nothing(constraint="uq_outbox_event_identity"))
        return {
            "tenant_id": scope.tenant_id,
            "asset_id": asset_id,
            "vendor": vendor,
            "advisory_id": advisory_id,
            "revision_sha256": revision_hash,
            "match_state": result.state,
            "exposure_state": result.exposure,
            "evidence_pointers": result.evidence_pointers,
            "reason": result.reason,
            "new_evaluation": inserted is not None,
        }


def _fortinet_affected_indices(pointers: list[str]) -> set[int]:
    return {int(match[1]) for pointer in pointers if (match := re.fullmatch(
        r"/vulnerabilities/(\d+)/product_status/known_affected/\d+", pointer,
    ))}



def list_findings(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    limit: int = 100, offset: int = 0, site_id: UUID | None = None,
    match_state: str | None = None, vendor: str | None = None,
    product: str | None = None, asset_id: UUID | None = None,
    advisory_id: str | None = None,
    decision: str | None = None,
    *, software: tuple[tuple[str, str], ...] = (), uncertain_only: bool = False,
    team_scope: str | None = None, site_ids: tuple[UUID, ...] = (),
    connection: Connection | None = None, report_as_of: datetime | None = None,
    include_assignment: bool = False, assignee_id: UUID | None = None, servers: bool | None = None,
) -> list[dict[str, object]]:
    if (not 1 <= limit <= (5001 if report_as_of is not None else 100)
        or offset < 0 or assignee_id is None and offset > 10_000 or len(site_ids) > 25):
        raise ValueError("invalid pagination")
    if match_state not in (None, "AFFECTED", "NOT_AFFECTED", "UNKNOWN"):
        raise ValueError("invalid match state")
    if decision not in (None, "OPEN", "COMPLETE") or uncertain_only and (decision or match_state):
        raise ValueError("invalid decision filter")
    if (vendor is not None and (not 1 <= len(vendor) <= 40 or vendor != vendor.strip())
        or product is not None and (not 1 <= len(product) <= 80 or product != product.strip())
        or advisory_id is not None and (not 1 <= len(advisory_id) <= 100
                                        or advisory_id != advisory_id.strip())):
        raise ValueError("invalid finding filter")
    with (nullcontext(connection) if connection is not None else engine.begin()) as connection:
        scope = authorize(connection, principal, tenant_id)
        query = select(
            Finding.tenant_id, Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id,
            Finding.latest_revision_sha256, Finding.latest_asset_fingerprint,
            Finding.match_state, Finding.exposure_state,
            Finding.reason, Finding.evidence_pointers, Finding.evaluated_at,
            Asset.site_id, Asset.hostname, Asset.product, Asset.version,
            Asset.platform, Asset.edition, Asset.model, Asset.responsible_team, Asset.customer_name,
            Asset.last_verified_at,
            *team_projection(scope.tenant_id),
            Asset.retired_at, Asset.external_id,
            AdvisoryRevision.source_url,
            _latest_revision_hash().label("current_revision_sha256"),
        ).join(Asset, (Finding.tenant_id == Asset.tenant_id) & (Finding.asset_id == Asset.id)).join(
            AdvisoryRevision,
            (Finding.vendor == AdvisoryRevision.vendor)
            & (Finding.vendor_advisory_id == AdvisoryRevision.vendor_advisory_id)
            & (Finding.latest_revision_sha256 == AdvisoryRevision.content_sha256),
        ).where(Finding.tenant_id == scope.tenant_id, ~_outside_current_product_scope(),
                *team_scope_conditions(team_scope, scope.tenant_id))
        if servers is not None:
            query = query.where((Finding.vendor == "microsoft") == servers)
        if site_ids:
            query = query.where(Asset.site_id.in_(site_ids))
        if site_id is not None:
            query = query.where(Asset.site_id == site_id)
        if asset_id is not None:
            query = query.where(Finding.asset_id == asset_id)
        else:
            query = query.where(Asset.retired_at.is_(None))
        if match_state is not None:
            query = query.where(Finding.match_state == match_state)
        if decision is not None:
            query = query.where(Finding.match_state == "AFFECTED")
        if vendor is not None:
            query = query.where(Finding.vendor == vendor)
        if product is not None:
            query = query.where(Asset.product == product)
        if software:
            query = query.where(tuple_(Asset.vendor, Asset.product).in_(software))
        if advisory_id is not None:
            query = query.where(Finding.vendor_advisory_id == advisory_id)
        if assignee_id is not None:
            query = query.where(assigned_to(assignee_id))
        query = query.order_by(
            case((Finding.match_state == "AFFECTED", 0),
                 (Finding.match_state == "UNKNOWN", 1), else_=2),
            Finding.evaluated_at.desc(), Finding.asset_id,
            Finding.vendor, Finding.vendor_advisory_id,
        )

        windows_context = evidence_context(connection, servers is not False and vendor in (None, "microsoft"))

        def prepare(rows: list[dict[str, object]]) -> list[dict[str, object]]:
            prepared = []
            for row in rows:
                result = dict(row)
                asset_stale = _assessment_fingerprint(
                    result, cast(str, result["vendor_advisory_id"]),
                    cast(str, result["latest_revision_sha256"]),
                    reason=result["reason"], windows=windows_context,
                ) != result["latest_asset_fingerprint"]
                source_stale = result.pop("current_revision_sha256") != result["latest_revision_sha256"]
                if result["vendor"] == "microsoft":
                    observed_stale = windows_context.observation_stale(result["last_verified_at"])
                    source_expired = windows_context.source_stale(cast(str, result["vendor_advisory_id"]))
                    asset_stale |= observed_stale
                    source_stale |= source_expired
                    if observed_stale or source_expired:
                        result["windows_stale_reason"] = (
                            "Verify current installed build and refresh MSRC release"
                            if observed_stale and source_expired else "Verify current installed build"
                            if observed_stale else "Refresh corresponding MSRC release")
                result["evaluation_stale"] = asset_stale or source_stale
                result["recheck_reason"] = ("ASSET_AND_ADVISORY" if asset_stale and source_stale
                                            else "ASSET" if asset_stale else "ADVISORY" if source_stale
                                            else None)
                prepared.append(result)
            workflow = latest_workflow_for_assets(
                connection, scope.tenant_id, {cast(UUID, item["asset_id"]) for item in prepared},
            )
            for result in prepared:
                workflow_key = (cast(UUID, result["asset_id"]), cast(str, result["vendor"]),
                                cast(str, result["vendor_advisory_id"]))
                latest_event = workflow.get(workflow_key)
                if assignee_id is not None:
                    result["last_change_at"] = latest_event["created_at"] if latest_event else None
                result["workflow_state"] = current_workflow_state(
                    latest_event, cast(str, result["latest_revision_sha256"]),
                    cast(str, result["latest_asset_fingerprint"]),
                    cast(bool, result["evaluation_stale"]), now=report_as_of,
                )
            return prepared

        if decision is None and not uncertain_only:
            results = prepare([dict(row) for row in connection.execute(
                query.limit(limit).offset(offset),
            ).mappings()])
        else:
            results = []
            matched = 0
            for chunk_offset in count(0, 250):
                rows = [dict(row) for row in connection.execute(
                    query.limit(250).offset(chunk_offset),
                ).mappings()]
                if not rows:
                    break
                for result in prepare(rows):
                    if uncertain_only:
                        if not result["evaluation_stale"] and result["match_state"] != "UNKNOWN":
                            continue
                    elif decision_bucket(cast(str, result["match_state"]),
                                         cast(bool, result["evaluation_stale"]),
                                         cast(str, result["workflow_state"])) != decision:
                        continue
                    if matched >= offset:
                        results.append(result)
                    matched += 1
                    if len(results) == limit:
                        break
                if len(results) == limit:
                    break
        if include_assignment or assignee_id is not None:
            assignment_projection(connection, tenant_id, principal.id, results)
        revision_keys = {
            (cast(str, item["vendor"]), cast(str, item["vendor_advisory_id"]),
             cast(str, item["latest_revision_sha256"]))
            for item in results if item["vendor"] in {"fortinet", "cisco", "microsoft"}
            or cvelist.is_cvelist(item["source_url"]) or direct.is_source(item["vendor"], item["source_url"])
        }
        windows = {}
        summaries: dict[tuple[str, str, str],
                        tuple[str | None, dict[int, str], list[dict[str, object]]]] = {}
        source_incomplete_revisions: set[tuple[str, str, str]] = set()
        cvrf_sources: dict[tuple[str, str, str], CvrfAdvisory] = {}
        direct_sources: dict[tuple[str, str, str], tuple[bytes, str, Any]] = {}
        cve_sources: dict[tuple[str, str, str], cvelist.Record] = {}
        cisco_sources: dict[tuple[str, str, str], CiscoMetadata] = {}
        fix_memo: dict[CiscoFixScope, tuple[str | None, str | None]] = {}
        cisco_fixed_sources: dict[tuple[str, str, str], bytes] = {}
        fortinet_sources: dict[tuple[str, str, str], tuple[bytes, str]] = {}
        fortinet_fix_memo: dict[tuple[tuple[str, str, str], AssetSoftware, tuple[str, ...]], str | None] = {}
        fixed_source_keys = {
            (entry["vendor"], entry["vendor_advisory_id"], entry["latest_revision_sha256"])
            for entry in results if entry["reason"] == VERIFIED_RELEASE_FIX
        }
        if revision_keys:
            source_rows = connection.execute(select(
                AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                AdvisoryRevision.content_sha256, AdvisoryRevision.source_url,
                AdvisoryRevision.raw_evidence,
            ).where(tuple_(
                AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                AdvisoryRevision.content_sha256,
            ).in_(revision_keys))).mappings()
            for source in source_rows:
                key = (
                    cast(str, source["vendor"]), cast(str, source["vendor_advisory_id"]),
                    cast(str, source["content_sha256"]),
                )
                try:
                    if cvelist.is_cvelist(source["source_url"]):
                        cve_sources[key] = cvelist.parse(source["raw_evidence"], source["source_url"])
                        continue
                    if direct.is_source(key[0], source["source_url"]):
                        document = direct.read(key[0], source["raw_evidence"], source["source_url"],
                                               expected_digest=key[2], expected_id=key[1])
                        direct_sources[key] = (source["raw_evidence"], source["source_url"], document)
                        continue
                    if key[0] == "microsoft":
                        windows[key] = json.loads(source["raw_evidence"])
                        continue
                    if key[0] == "cisco":
                        metadata = cisco_finding_metadata(source["raw_evidence"], key[1])
                        summaries[key] = (metadata.title, metadata.cves, metadata.entries)
                        cisco_sources[key] = metadata
                        if key in fixed_source_keys or reviewed_ise(*key[1:]):
                            cisco_fixed_sources[key] = source["raw_evidence"]
                        continue
                    if source["source_url"].startswith(CVRF_URL_PREFIX):
                        cvrf_sources[key] = normalize_cvrf(source["raw_evidence"], source["source_url"])
                        continue
                    parsed = normalize_csaf(source["raw_evidence"], source["source_url"])
                    entries = cast(list[dict[str, object]], parsed["entries"])
                    cves = {index: cast(str, entry["cve"]) for index, entry in enumerate(entries)
                            if isinstance(entry.get("cve"), str)}
                    summaries[key] = (cast(str | None, parsed["title"]), cves, entries)
                    fortinet_sources[key] = source["raw_evidence"], source["source_url"]
                    if not entries:
                        source_incomplete_revisions.add(key)
                except direct.SOURCE_ERRORS:
                    summaries[key] = (None, {}, [])
                    source_incomplete_revisions.add(key)
        fix_references = {
            key: load_first_fixed_reference(connection, source)
            for key, source in cisco_sources.items() if source.first_fixed_reference
        }
        netgate_releases = (direct.netgate_released(connection)
                            if any(k[0] == "netgate" for k in direct_sources) else frozenset())
        for result in results:
            key = (cast(str, result["vendor"]), cast(str, result["vendor_advisory_id"]),
                   cast(str, result["latest_revision_sha256"]))
            title, cves, entries = summaries.get(key, (None, {}, []))
            if key in cve_sources:
                record = cve_sources[key]
                info = cvelist.metadata(record, key[0])
                current = result["match_state"] == "AFFECTED" and not result["evaluation_stale"]
                result.update(advisory_title=info["title"], source_incomplete=info["source_incomplete"],
                              matched_cves=[record.cve] if current else [],
                              source_descriptions=[], matched_impacts=[], matched_cvss_scores=[])
                if current:
                    rating = info["advisory_cvss_rating"]
                    # A published scenario is useful for advisory triage but not
                    # evidence of an installed device configuration or matched severity.
                    if rating and rating.get("scope") != "scenario":
                        result["matched_cvss_scores"] = [{
                            "cve": record.cve, "severity": rating["severity"],
                            "cvss_version": rating["cvss_version"], "cvss_kind": rating["kind"],
                            # Consumers of base scores must not mistake CVSS-BT for base.
                            "score": info["advisory_cvss_base_score"],
                            "vendor_score": rating["score"], "source_pointer": rating["source_pointer"],
                        }]
                    outcome = cvelist.evaluate(record, key[0], AssetSoftware(
                        cast(str, result["product"]), cast(str, result["version"]),
                        cast(str | None, result["platform"]), cast(str | None, result["edition"]),
                        cast(str | None, result["model"])))
                    if (outcome.fixed_version
                            and list(outcome.evidence_pointers) == result["evidence_pointers"]):
                        result["cvelist_first_fixed"] = {"version": outcome.fixed_version,
                            "source": "CVE List CNA",
                            "revision": key[2], "advisory": key[1], "product": result["product"],
                            "installed": result["version"], "model": result["model"],
                            "platform": result["platform"], "edition": result["edition"]}
                continue
            if key in direct_sources:
                raw, url, document = direct_sources[key]
                info = direct.describe(key[0], document)
                pointers = cast(list[str], result["evidence_pointers"])
                current = result["match_state"] == "AFFECTED" and not result["evaluation_stale"]
                positive = direct.positive_map(key[0], document)
                result.update(advisory_title=info["title"], source_incomplete=info["source_incomplete"],
                              source_format=info["source_format"], source_descriptions=[], matched_impacts=[],
                              matched_cves=sorted({cve for p in pointers for cve in positive.get(p, ())})
                              if current else [],
                              matched_cvss_scores=direct.scores_for(key[0], document, pointers)
                              if current else [])
                if current and result["workflow_state"] != "RECHECK_PENDING":
                    outcome = direct.evaluate(key[0], raw, url, AssetSoftware(
                        cast(str, result["product"]), cast(str, result["version"]),
                        cast(str | None, result["platform"]), cast(str | None, result["edition"]),
                        cast(str | None, result["model"])), expected_digest=key[2], expected_id=key[1],
                        released=netgate_releases)
                    if (outcome.state == "AFFECTED" and outcome.fixed_version
                            and list(outcome.evidence_pointers) == pointers):
                        result["direct_first_fixed"] = {"version": outcome.fixed_version,
                            "source": direct.SOURCE_LABELS[key[0]], "revision": key[2], "advisory": key[1],
                            "product": result["product"], "installed": result["version"],
                            "model": result["model"],
                            "platform": result["platform"], "edition": result["edition"]}
                continue
            if key in windows:
                evidence = windows[key]["products"].get(result["product"], {})
                from beacon.windows import rating, verified_update, verified_winre_update

                update_evidence = verified_update(result["reason"])
                if not result["evaluation_stale"] and update_evidence:
                    result["fixed_build"], result["fix_kb"] = update_evidence
                winre = verified_winre_update(result["reason"], cast(str, result["product"]))
                if not result["evaluation_stale"] and winre:
                    result["component_fix"] = {"kind": "winre", "kb": winre[1], "fixed_build": winre[0]}
                severity, score = rating(evidence)
                current = result["match_state"] == "AFFECTED" and not result["evaluation_stale"]
                result.update(advisory_title=windows[key]["title"], windows_evidence=evidence,
                              matched_cves=[key[1]] if current else [],
                              source_descriptions=[],
                              matched_impacts=evidence.get("impacts", []) if current else [],
                              matched_cvss_scores=[{
                                  "cve": key[1], "severity": severity, "cvss_version": "3.1",
                                  "source_pointer": "/products/" + str(result["product"]) + "/scores",
                                  "score": score,
                              }] if current and severity and score is not None else [])
                continue
            cvrf = cvrf_sources.get(key)
            if cvrf is not None:
                result["advisory_title"] = cvrf.title
                result["source_incomplete"] = not cvrf.vulnerabilities
                result["matched_cves"] = (cvrf.cves(set(cast(list[str], result["evidence_pointers"])))
                                          if result["match_state"] == "AFFECTED" else [])
                result["source_descriptions"] = []
                result["matched_impacts"] = []
                result["matched_cvss_scores"] = []
                continue
            result["advisory_title"] = title
            result["source_incomplete"] = key in source_incomplete_revisions
            pointers = cast(list[str], result["evidence_pointers"])
            product = inventory_product(key[0], cast(str, result["product"]))
            if key[0] == "fortinet" and not result["evaluation_stale"]:
                scopes = matched_firmware_scopes(entries, product, cast(str, result["match_state"]), pointers)
                if scopes:
                    result["matched_firmware_scopes"] = scopes
            if (key in fortinet_sources and result["match_state"] == "AFFECTED"
                    and not result["evaluation_stale"] and result["workflow_state"] != "RECHECK_PENDING"):
                software_input = AssetSoftware(
                    product, cast(str, result["version"]), cast(str | None, result["platform"]),
                    cast(str | None, result["edition"]), cast(str | None, result["model"]),
                )
                fix_key = key, software_input, tuple(pointers)
                if fix_key not in fortinet_fix_memo:
                    raw, url = fortinet_sources[key]
                    try:
                        fortinet_fix_memo[fix_key] = fortinet_first_fixed(
                            entries, software_input, pointers, raw, url, key[1], key[2],
                        )
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        fortinet_fix_memo[fix_key] = None
                if minimum := fortinet_fix_memo[fix_key]:
                    result["fortinet_first_fixed"] = {
                        "version": minimum, "source": "csaf", "revision": key[2], "advisory": key[1],
                        "product": result["product"], "installed": result["version"],
                        "model": result["model"], "recorded_platform": result["platform"],
                        "edition": result["edition"],
                    }
            if (key[0] == "fortinet" and result["match_state"] == "NOT_AFFECTED"
                and not result["evaluation_stale"]):
                fixed_floor = reviewed_fixed_release_floor(
                    key[1], key[2], product, cast(str, result["version"]), cast(str | None, result["model"]),
                )
                if fixed_floor is None and result["reason"] in (DOCUMENTED_FORTIOS_FIX, VERIFIED_RELEASE_FIX):
                    documented = documented_fortinet_floor(entries, AssetSoftware(
                        product, cast(str, result["version"]), cast(str | None, result["platform"]),
                        cast(str | None, result["edition"]), cast(str | None, result["model"]),
                    ), key[1], key[2])
                    if documented is not None and documented[1] in pointers:
                        fixed_floor = documented[0]
                if fixed_floor is not None:
                    result["fixed_firmware_from"] = (
                        f"{fixed_floor.major}.{fixed_floor.minor}.{fixed_floor.patch}"
                    )
            if key in cisco_sources:
                display_fix(result, cisco_sources[key], fix_memo, fix_references.get(key))
            ise_fix = (product == "ise" and reviewed_ise(*key[1:])
                       and result["match_state"] == "AFFECTED" and not result["retired_at"])
            if (key[0] == "cisco" and not result["evaluation_stale"]
                and (ise_fix or (result["match_state"] == "NOT_AFFECTED"
                                 and result["reason"] == VERIFIED_RELEASE_FIX))
                and key in cisco_fixed_sources):
                try:
                    fixed = evaluate_cisco(cisco_fixed_sources[key], AssetSoftware(
                        product, cast(str, result["version"]), cast(str | None, result["platform"]),
                        cast(str | None, result["edition"]), cast(str | None, result["model"]),
                    ), reference=fix_references.get(key))
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    pass
                else:
                    if ise_fix and fixed.state == "AFFECTED" and fixed.fixed_version:
                        result["cisco_first_fixed"] = {
                            "version": fixed.fixed_version, "source": "csaf", "platform": "Cisco ISE",
                            "revision": key[2], "advisory": key[1], "installed": result["version"],
                            "model": result["model"], "recorded_platform": None, "product": result["product"],
                        }
                    elif fixed.state == "NOT_AFFECTED" and fixed.reason == VERIFIED_RELEASE_FIX:
                        result["fixed_firmware_from"] = fixed.fixed_version
            if (key[0] == "fortinet" and result["match_state"] == "AFFECTED"
                and result["exposure_state"] == "UNKNOWN"
                and not result["evaluation_stale"]):
                if (action := reviewed_exposure_check(key[1], key[2], product)) is not None:
                    result["verification_action"] = action
            indices: set[int] = set()
            if result["match_state"] == "AFFECTED":
                if key[0] == "cisco":
                    if (cisco_metadata := cisco_sources.get(key)) is not None:
                        indices = cisco_matched_cve_indices(
                            cisco_metadata, product, pointers,
                        )
                else:
                    indices = _fortinet_affected_indices(pointers)
            result["matched_cves"] = sorted({cves[index] for index in indices if index in cves})
            result["source_descriptions"] = (reference_descriptions(
                entries, cast(str, result["vendor_advisory_id"]), indices,
            ) if result["vendor"] == "fortinet" and indices else [])
            result["matched_impacts"] = (matched_impacts(entries, indices)
                                         if result["vendor"] == "fortinet" and indices else [])
            result["matched_cvss_scores"] = []
            if (result["match_state"] == "AFFECTED"
                and not (key[0] == "cisco" and product == "meraki_ms")):
                result["matched_cvss_scores"] = (
                    cisco_matched_cvss(entries, cves, pointers) if key[0] == "cisco"
                    else matched_cvss_scores(
                        entries, product, cast(str | None, result["platform"]), pointers,
                    )
                )
        descriptions = descriptions_for_revisions(connection, revision_keys)
        kev_entries = matched_kev_entries(connection, {
            cve for result in results for cve in cast(list[str], result["matched_cves"])
        })
        for result in results:
            key = (cast(str, result["vendor"]), cast(str, result["vendor_advisory_id"]),
                   cast(str, result["latest_revision_sha256"]))
            result["advisory_description"] = descriptions.get(key)
            result["matched_kev"] = [kev_entries[cve] for cve in cast(list[str], result["matched_cves"])
                                     if cve in kev_entries]
        from beacon.device_models import add_model_labels

        add_model_labels(connection, principal, results)
        for row in results:
            details = cast(Lifecycle, row.get("model_lifecycle") or {})
            if not details.get("last_train") or row["evaluation_stale"]:
                continue
            fix = cast(dict[str, object], row.get("cisco_first_fixed") or {})
            target = fix.get("version")
            if isinstance(target, str) and above_last_train(target, details):
                row.pop("cisco_first_fixed", None)
                row["lifecycle_action"] = "NO_COMPATIBLE_PATCH"
                continue
            if (inventory_product("cisco", cast(str, row["product"])) != "asa"
                or row["match_state"] not in {"UNKNOWN", "AFFECTED"}):
                continue
            key = (cast(str, row["vendor"]), cast(str, row["vendor_advisory_id"]),
                   cast(str, row["latest_revision_sha256"]))
            reference = fix_references.get(key)
            cisco_source = cisco_sources.get(key)
            if (
                cisco_source is None or reference is None
                or cisco_source.branch_fixes or not cisco_source.first_fixed_reference
            ):
                continue
            rules = [rule for (os, train), rule in reference.branch_fixes.items()
                     if os == "asa" and not train.endswith(" and earlier")]
            if rules and all(rule is not None and above_last_train(rule.version, details) for rule in rules):
                row["lifecycle_action"] = ("NO_COMPATIBLE_PATCH" if row["match_state"] == "AFFECTED"
                                           else "NO_COMPATIBLE_VENDOR_FIX_LISTED")
                if row["lifecycle_action"] == "NO_COMPATIBLE_VENDOR_FIX_LISTED":
                    context = incompatible_asa_fix_reference(cisco_source, reference, details)
                    if context is not None:
                        row["cisco_vendor_fix_reference"] = context
        return results


def _verified_action_progress(
    connection: Connection, tenant: UUID, page: list[WorkAction],
    candidates: set[tuple[UUID, tuple[str, str]]], devices: dict[UUID, ActionDevice],
) -> None:
    # Verification needs an observed version transition tied to the previous matched evidence.
    groups = {action.key: action for action in page if action.minimum is not None}
    relevant = {(item.vendor, item.advisory) for action in groups.values() for item in action.findings}
    keys = [(asset, *identity) for asset, identity in candidates if identity in relevant]
    cache: dict[tuple[str, str, str], tuple[dict[str, object], dict[str, object]]] = {}
    for offset in range(0, len(keys), 100):
        rows = connection.execute(select(
            EvaluationHistory.asset_id, EvaluationHistory.vendor.label("finding_vendor"),
            EvaluationHistory.vendor_advisory_id, EvaluationHistory.revision_sha256,
            EvaluationHistory.asset_fingerprint, EvaluationHistory.evidence_pointers,
            AssetObservation.old_version,
            Asset.vendor, Asset.product, Asset.platform, Asset.edition, Asset.model,
            AdvisoryRevision.raw_evidence, AdvisoryRevision.source_url,
        ).join(Asset, (Asset.tenant_id == EvaluationHistory.tenant_id)
               & (Asset.id == EvaluationHistory.asset_id)).join(
            Finding, (Finding.tenant_id == EvaluationHistory.tenant_id)
            & (Finding.asset_id == EvaluationHistory.asset_id)
            & (Finding.vendor == EvaluationHistory.vendor)
            & (Finding.vendor_advisory_id == EvaluationHistory.vendor_advisory_id)
            & (Finding.latest_revision_sha256 == EvaluationHistory.revision_sha256),
        ).join(AssetObservation, (AssetObservation.tenant_id == Asset.tenant_id)
               & (AssetObservation.asset_id == Asset.id)
               & (AssetObservation.new_version == Asset.version)
               & (AssetObservation.observed_at > EvaluationHistory.evaluated_at)
               & (AssetObservation.observed_at <= Finding.evaluated_at)).join(
            AdvisoryRevision, (AdvisoryRevision.vendor == EvaluationHistory.vendor)
            & (AdvisoryRevision.vendor_advisory_id == EvaluationHistory.vendor_advisory_id)
            & (AdvisoryRevision.content_sha256 == EvaluationHistory.revision_sha256),
        ).where(EvaluationHistory.tenant_id == tenant, EvaluationHistory.match_state == "AFFECTED",
                tuple_(EvaluationHistory.asset_id, EvaluationHistory.vendor,
                       EvaluationHistory.vendor_advisory_id).in_(keys[offset:offset + 100]))
          .order_by(AssetObservation.observed_at.desc())).mappings()
        for row in rows:
            asset = devices[row["asset_id"]]
            source_key = row["finding_vendor"], row["vendor_advisory_id"], row["revision_sha256"]
            old = row["old_version"]
            fields = {name: row[name] for name in ("vendor", "product", "model", "platform", "edition")}
            fields["version"] = old
            if source_key[0] == "microsoft":
                # Patch-group verification is not implemented for Windows.
                continue
            if _assessment_fingerprint(fields, source_key[1], source_key[2]) != row["asset_fingerprint"]:
                continue
            try:
                if source_key not in cache:
                    parsed = normalize_csaf(row["raw_evidence"], row["source_url"])
                    cache[source_key] = parsed, vendor_remediations(parsed)
                parsed, guidance = cache[source_key]
                before = replace(asset, version=old)
                minimum = vendor_minimum(parsed, before.product, old, before.platform, before.edition,
                                         row["evidence_pointers"], guidance)
                if minimum is None:
                    continue
                target, current = Version.parse(minimum), Version.parse(asset.version)
                if current.branch != target.branch or current < target:
                    continue
                # A cross-device group only uses the same labelled customer, team and starting software.
                action = groups.get(before.group_key(minimum, *source_key[:2]))
                if action:
                    action.verify(asset, *source_key[:2])
            except (ValueError, TypeError, UnicodeError, RecursionError):
                continue


def finding_overview(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    site_id: UUID | None = None, vendor: str | None = None,
    product: str | None = None, include_unresolved: bool = False,
    limit: int = 50, offset: int = 0,
    search: str | None = None, severity: str | None = None,
    advisory_ids: frozenset[str] | None = None,
    *, group_by: str = "advisory", decision: str | None = None,
    sort: str = "severity", direction: str = "desc",
    uncertain_only: bool = False, asset_id: UUID | None = None,
    software: tuple[tuple[str, str], ...] = (),
    include_unassessed: bool = False,
    catalog_products: tuple[tuple[str, str], ...] = (),
    team_scope: str | None = None, customer: str | None = None,
    grouped_actions: bool = False, work_id: str | None = None, work_offset: int = 0,
    work_device: UUID | None = None, work_member_offset: int = 0,
    work_limit: int = 25, work_member_limit: int = 25,
    site_ids: tuple[UUID, ...] = (), vendors: tuple[str, ...] = (),
    customer_report: bool = False, servers: bool | None = None,
) -> dict[str, object]:
    """Aggregate authorized assessments and optionally shared catalog entries.

    Group filters and sorting precede pagination. Catalog products are exact
    source display names, not canonical asset software identities.

    Metrics describe the selected inventory scope, not the filtered group list.
    Asset severity counts use matched scores only, never source-wide fallback.
    """
    if (not 1 <= limit <= 100 or not 0 <= offset <= 10_000
        or max(len(site_ids), len(vendors)) > 25
        or any(not 1 <= len(value) <= 40 or value != value.strip() or not value.isprintable()
               for value in vendors)
        or vendor is not None and (not 1 <= len(vendor) <= 40 or vendor != vendor.strip())
        or product is not None and (not 1 <= len(product) <= 80 or product != product.strip())
        or search is not None and (not 1 <= len(search) <= 120 or search != search.strip()
                                   or any(ord(character) < 32 for character in search))
        or customer is not None and (not 1 <= len(customer) <= 120 or customer != customer.strip()
                                     or not customer.isprintable())
        or severity not in (None, *SEVERITY_RANK, "UNRATED")
        or group_by not in ("advisory", "asset", "remediation")
        or grouped_actions and group_by != "remediation"
        or not 0 <= work_offset <= 10_000 or not 0 <= work_member_offset <= 10_000
        or not 1 <= work_limit <= 100 or not 1 <= work_member_limit <= 100
        or work_device is not None and work_id is None
        or work_id is not None and (not grouped_actions or not re.fullmatch(r"[a-f0-9]{64}", work_id))
        or group_by == "remediation" and (decision != "OPEN" or include_unresolved or uncertain_only
                                         or (asset_id is not None and not grouped_actions)
                                         or advisory_ids is not None
                                         or sort not in ("priority", "severity", "open"))
        or decision not in (None, "OPEN", "COMPLETE")
        or sort not in ("severity", "affected", "open", "uncertain", "priority", *ADVISORY_DATE_SORTS)
        or group_by == "asset" and sort in (*ADVISORY_DATE_SORTS, "priority")
        or include_unassessed and (group_by != "advisory" or asset_id is not None
                                  or bool(software) or product is not None
                                  or advisory_ids is not None)
        or catalog_products and not include_unassessed
        or direction not in ("asc", "desc")
        or advisory_ids is not None and (len(advisory_ids) > 50
            or any(not 1 <= len(item) <= 80 for item in advisory_ids))):
        raise ValueError("invalid overview filter")
    db = engine.execution_options(isolation_level="REPEATABLE READ") if customer_report else engine
    with db.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        customer_name: str | None = None
        report_time: datetime | None = None
        assessed_assets: set[UUID] = set()
        accepted_risk = 0
        if customer_report:
            if (scope.role not in {"admin", "analyst"}
                    and "reports_export" not in (principal.feature_permissions or ())):
                raise PermissionError("customer report requires delegated report access")
            customer_name = connection.scalar(select(Tenant.name).where(
                Tenant.id == scope.tenant_id, Tenant.retired_at.is_(None),
            ))
            if customer_name is None:
                raise LookupError("customer not found")
            report_time = connection.scalar(select(func.transaction_timestamp()))
        windows_context = evidence_context(connection, servers is not False and vendor in (None, "microsoft"))
        area_conditions = () if servers is None else ((func.lower(Asset.vendor) == "microsoft") == servers,)
        # Options are inventory-scoped and independent of the selected product.
        options_query = select(Asset.vendor, Asset.product).where(
            Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None),
            *area_conditions,
            *team_scope_conditions(team_scope, scope.tenant_id),
        )
        if site_id is not None:
            options_query = options_query.where(Asset.site_id == site_id)
        if asset_id is not None:
            options_query = options_query.where(Asset.id == asset_id)
        options = [dict(row) for row in connection.execute(
            options_query.distinct().order_by(Asset.vendor, Asset.product).limit(501)
        ).mappings()] if advisory_ids is None else []
        customers_query = select(Asset.customer_name).where(
            Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None),
            *area_conditions, Asset.customer_name.is_not(None),
            *team_scope_conditions(team_scope, scope.tenant_id),
        )
        if site_id is not None:
            customers_query = customers_query.where(Asset.site_id == site_id)
        if asset_id is not None:
            customers_query = customers_query.where(Asset.id == asset_id)
        customers = list(connection.scalars(
            customers_query.distinct().order_by(Asset.customer_name).limit(101),
        )) if group_by == "remediation" or customer is not None else []
        query = select(
            Finding.vendor, Finding.vendor_advisory_id, Finding.asset_id,
            Finding.match_state, Finding.reason, Finding.latest_revision_sha256,
            Finding.latest_asset_fingerprint, Finding.evidence_pointers,
            Asset.site_id, Site.name.label("site_name"), Asset.hostname,
            Asset.vendor.label("asset_vendor"), Asset.product, Asset.version,
            Asset.platform, Asset.edition, Asset.model, Asset.customer_name, Asset.last_verified_at,
            _latest_revision_hash().label("current_revision_sha256"),
        ).join(Asset, (Finding.tenant_id == Asset.tenant_id)
               & (Finding.asset_id == Asset.id)).join(
                   Site, (Asset.tenant_id == Site.tenant_id) & (Asset.site_id == Site.id),
               ).where(Finding.tenant_id == scope.tenant_id, ~_outside_current_product_scope(),
                *team_scope_conditions(team_scope, scope.tenant_id))
        if grouped_actions:
            query = query.add_columns(effective_team(scope.tenant_id).label("effective_team"))
        if site_id is not None:
            query = query.where(Asset.site_id == site_id)
        if customer is not None:
            query = query.where(Asset.customer_name == customer)
        if site_ids:
            query = query.where(Asset.site_id.in_(site_ids))
        if servers is not None:
            query = query.where((Finding.vendor == "microsoft") == servers)
        if vendors:
            query = query.where(Finding.vendor.in_(vendors))
        if vendor is not None:
            query = query.where(Finding.vendor == vendor)
        if product is not None:
            query = query.where(Asset.product == product)
        if software:
            query = query.where(tuple_(Asset.vendor, Asset.product).in_(software))
        if asset_id is not None:
            query = query.where(Finding.asset_id == asset_id)
        if grouped_actions or asset_id is None:
            query = query.where(Asset.retired_at.is_(None))
        if advisory_ids is not None:
            query = query.where(Finding.vendor_advisory_id.in_(advisory_ids))
        groups: dict[tuple[str, str], dict[str, object]] = {}
        site_impacts: dict[tuple[str, str], dict[UUID, dict[str, object]]] = {}
        affected_evidence: dict[tuple[str, str], list[tuple[UUID, str, str, str | None, list[str]]]] = {}
        asset_groups: dict[UUID, dict[str, object]] = {}
        affected_assets: set[UUID] = set()
        current_affected: list[tuple[UUID, tuple[str, str], str, str, UUID]] = []
        action_devices: dict[UUID, dict[str, object]] = {}
        grouped_devices: dict[UUID, ActionDevice] = {}
        verified_candidates: set[tuple[UUID, tuple[str, str]]] = set()
        action_minimums: dict[tuple[UUID, tuple[str, str]], str] = {}
        action_scores: dict[tuple[UUID, tuple[str, str]], str] = {}
        not_affected_assessments = 0
        unresolved_assessments = 0
        no_product_status_assessments = 0
        for row in connection.execute(query).mappings().yield_per(500):
            key = (cast(str, row["vendor"]), cast(str, row["vendor_advisory_id"]))
            group = groups.setdefault(key, {
                "vendor": key[0], "advisory_id": key[1],
                "affected_assets": 0, "not_affected_assets": 0,
                "unresolved_assets": 0, "pending_recheck": 0,
                "no_product_status_assets": 0,
                "open_decisions": 0, "completed_decisions": 0, "workflow_review_assets": 0,
                "verified_fixed_assets": 0,
                "has_assessments": True,
            })
            site = site_impacts.setdefault(key, {}).setdefault(cast(UUID, row["site_id"]), {
                "site_id": str(row["site_id"]), "site_name": row["site_name"],
                "affected_assets": 0, "uncertain_assets": 0, "open_devices": 0,
            })
            asset_fingerprint = _assessment_fingerprint({
                "vendor": row["asset_vendor"], "product": row["product"],
                "version": row["version"], "platform": row["platform"],
                "edition": row["edition"], "model": row["model"],
            }, key[1], cast(str, row["latest_revision_sha256"]),
                reason=row["reason"], windows=windows_context)
            stale = (asset_fingerprint != row["latest_asset_fingerprint"]
                     or row["current_revision_sha256"] != row["latest_revision_sha256"]
                     or key[0] == "microsoft" and (windows_context.source_stale(key[1])
                         or windows_context.observation_stale(row["last_verified_at"])))
            row_asset_id = cast(UUID, row["asset_id"])
            if customer_report:
                assessed_assets.add(row_asset_id)
            asset_group = None
            if group_by == "asset":
                asset_group = asset_groups.setdefault(row_asset_id, {
                    "asset_id": str(row_asset_id), "hostname": row["hostname"],
                    "site_id": str(row["site_id"]), "site_name": row["site_name"],
                    "vendor": row["asset_vendor"], "product": row["product"], "version": row["version"],
                    "affected_findings": 0, "uncertain_assessments": 0, "not_affected_assessments": 0,
                    "open_decisions": 0, "completed_decisions": 0,
                    "severity_counts": {label: 0 for label in (*SEVERITY_RANK, "UNRATED")},
                })
                counter = ("uncertain_assessments" if stale or row["match_state"] == "UNKNOWN"
                           else "affected_findings" if row["match_state"] == "AFFECTED"
                           else "not_affected_assessments")
                asset_group[counter] = cast(int, asset_group[counter]) + 1
                if counter == "affected_findings":
                    cast(dict[str, int], asset_group["severity_counts"])["UNRATED"] += 1
            if grouped_actions:
                grouped_devices[row_asset_id] = ActionDevice(
                    str(row_asset_id), row["hostname"], str(row["site_id"]), row["site_name"], key[0],
                    inventory_product(key[0], row["product"]), row["version"], row["model"],
                    row["platform"], row["edition"], row["effective_team"], row["customer_name"],
                )
                explicit_negative = row["reason"] in (
                    "explicit known_not_affected rules cover installed product and version",
                    DOCUMENTED_FORTIOS_FIX, VERIFIED_RELEASE_FIX,
                )
                if (not stale and row["match_state"] == "NOT_AFFECTED" and key[0] == "fortinet"
                    and explicit_negative):
                    verified_candidates.add((row_asset_id, key))
            if stale:
                group["pending_recheck"] = cast(int, group["pending_recheck"]) + 1
                site["uncertain_assets"] = cast(int, site["uncertain_assets"]) + 1
                unresolved_assessments += 1
            elif row["match_state"] == "AFFECTED":
                group["affected_assets"] = cast(int, group["affected_assets"]) + 1
                site["affected_assets"] = cast(int, site["affected_assets"]) + 1
                affected_assets.add(row_asset_id)
                if group_by == "remediation":
                    action_devices[row_asset_id] = {
                        "asset_id": str(row_asset_id), "hostname": row["hostname"],
                        "site_name": row["site_name"], "vendor": row["asset_vendor"],
                        "product": row["product"], "version": row["version"], "edition": row["edition"],
                    }
                current_affected.append((
                    cast(UUID, row["asset_id"]), key,
                    cast(str, row["latest_revision_sha256"]),
                    cast(str, row["latest_asset_fingerprint"]),
                    cast(UUID, row["site_id"]),
                ))
                if key[0] in {"fortinet", "cisco", "microsoft", *direct.VENDORS, *cvelist.VENDORS}:
                    affected_evidence.setdefault(key, []).append((
                        row_asset_id, cast(str, row["latest_revision_sha256"]),
                        inventory_product(key[0], cast(str, row["product"])),
                        cast(str | None, row["platform"]),
                        cast(list[str], row["evidence_pointers"]),
                    ))
            elif row["match_state"] == "NOT_AFFECTED":
                group["not_affected_assets"] = cast(int, group["not_affected_assets"]) + 1
                not_affected_assessments += 1
                # Do not count plain not-affected assessments as completed work.
                if (row["reason"] in (DOCUMENTED_FORTIOS_FIX, VERIFIED_RELEASE_FIX)
                    or key[0] == "microsoft" and verified_covered_update(row["reason"])
                    or key[0] == "fortinet" and reviewed_fixed_release_floor(
                        key[1], cast(str, row["latest_revision_sha256"]),
                        inventory_product(key[0], row["product"]), cast(str, row["version"]),
                        cast(str | None, row["model"]),
                    ) is not None):
                    group["verified_fixed_assets"] = cast(int, group["verified_fixed_assets"]) + 1
            elif row["reason"] == NO_FORTIOS_STATUS_REASON:
                group["no_product_status_assets"] = cast(int, group["no_product_status_assets"]) + 1
                site["uncertain_assets"] = cast(int, site["uncertain_assets"]) + 1
                no_product_status_assessments += 1
            else:
                group["unresolved_assets"] = cast(int, group["unresolved_assets"]) + 1
                site["uncertain_assets"] = cast(int, site["uncertain_assets"]) + 1
                unresolved_assessments += 1
        workflow = latest_workflow_for_assets(
            connection, scope.tenant_id, {asset_id for asset_id, _, _, _, _ in current_affected},
        )
        open_affected_findings = 0
        open_pairs: set[tuple[UUID, tuple[str, str]]] = set()
        action_progress: dict[tuple[UUID, tuple[str, str]], str] = {}
        open_assets: set[UUID] = set()
        open_sites: set[UUID] = set()
        for asset_id, key, revision_sha256, asset_fingerprint, row_site_id in current_affected:
            state = current_workflow_state(
                workflow.get((asset_id, *key)), revision_sha256, asset_fingerprint, False,
                now=report_time,
            )
            group = groups[key]
            if group_by == "asset":
                asset_group = asset_groups[asset_id]
                field = "completed_decisions" if state in COMPLETED_DECISIONS else "open_decisions"
                asset_group[field] = cast(int, asset_group[field]) + 1
            if customer_report and state == "ACCEPTED_RISK":
                accepted_risk += 1
            if state in COMPLETED_DECISIONS:
                group["completed_decisions"] = cast(int, group["completed_decisions"]) + 1
            else:
                group["open_decisions"] = cast(int, group["open_decisions"]) + 1
                site = site_impacts[key][row_site_id]
                if state in {"AWAITING_VERIFICATION", "NEEDS_REVIEW"}:
                    group["workflow_review_assets"] = cast(int, group["workflow_review_assets"]) + 1
                site["open_devices"] = cast(int, site["open_devices"]) + 1
                open_affected_findings += 1
                open_pairs.add((asset_id, key))
                if group_by == "remediation":
                    action_progress[asset_id, key] = state
                open_assets.add(asset_id)
                open_sites.add(row_site_id)
        affected_groups = sum(cast(int, group["affected_assets"]) > 0 for group in groups.values())
        vendor_options = list(connection.scalars(
            select(AdvisoryRevision.vendor).distinct().order_by(AdvisoryRevision.vendor).limit(100)
        )) if advisory_ids is None else []
        metrics = {
            "vendor_options": vendor_options,
            "customers": customers[:100], "customers_truncated": len(customers) > 100,
            "affected_advisories": affected_groups, "affected_assets": len(affected_assets),
            "open_affected_findings": open_affected_findings,
            "not_affected_assessments": not_affected_assessments,
            "unresolved_assessments": unresolved_assessments,
            "no_product_status_assessments": no_product_status_assessments,
            "product_options": options[:500], "product_options_truncated": len(options) > 500,
        }

        def record_asset_severity(row_asset_id: UUID, scores: list[dict[str, str | None]]) -> None:
            if group_by != "asset":
                return
            rank = max((cast(str, score["severity"]) for score in scores
                        if score.get("severity") in SEVERITY_RANK),
                       key=SEVERITY_RANK.__getitem__, default=None)
            if rank is not None:
                counts = cast(dict[str, int], asset_groups[row_asset_id]["severity_counts"])
                counts["UNRATED"] -= 1
                counts[rank] += 1

        def has_decision(group: dict[str, object]) -> bool:
            field = "open_decisions" if decision == "OPEN" else "completed_decisions"
            return decision is None or cast(int, group[field]) > 0

        def uncertainty(group: dict[str, object]) -> int:
            return sum(cast(int, group[field]) for field in
                       ("unresolved_assets", "pending_recheck", "no_product_status_assets"))

        open_keys = {key for _, key in open_pairs}
        native_network = ("fortinet", "cisco", *sorted(direct.VENDORS))
        native_scope = (("microsoft",) if servers else native_network if servers is False
                        else (*native_network, "microsoft"))
        catalog_scope = select(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id).where(
            or_(AdvisoryRevision.vendor.in_(native_scope),
                AdvisoryRevision.source_url.startswith(cvelist.SOURCE_PREFIX)
                if servers is not True else literal(False)),
        ).distinct()
        metrics.update({
            "open_advisories": len(open_keys), "open_assets": len(open_assets), "open_sites": len(open_sites),
            "handled_advisories": sum(
                cast(int, group["completed_decisions"]) > 0 for group in groups.values()
            ),
            "uncertain_advisories": sum(uncertainty(group) > 0 for group in groups.values()),
            "catalog_advisories": connection.scalar(
                select(func.count()).select_from(catalog_scope.subquery()),
            ),
        })

        if include_unassessed:
            catalog = catalog_scope
            if vendors:
                catalog = catalog.where(AdvisoryRevision.vendor.in_(vendors))
            if vendor is not None:
                catalog = catalog.where(AdvisoryRevision.vendor == vendor)
            for identity in connection.execute(catalog):
                key = (identity.vendor, identity.vendor_advisory_id)
                if key not in groups:
                    groups[key] = {
                        "vendor": key[0], "advisory_id": key[1],
                        "affected_assets": 0, "not_affected_assets": 0,
                        "unresolved_assets": 0, "pending_recheck": 0,
                        "no_product_status_assets": 0,
                        "open_decisions": 0, "completed_decisions": 0,
                        "has_assessments": False,
                    }

        visible = [group for group in groups.values()
                   if (cast(int, group["affected_assets"]) > 0 if group_by == "asset" else (
                       (uncertainty(group) > 0 if uncertain_only
                        else include_unresolved or include_unassessed
                        or cast(int, group["affected_assets"]) > 0)
                       and (include_unassessed or has_decision(group))))]
        if include_unassessed:
            # Read source metadata for catalog facets before workflow filtering.
            visible = list(groups.values())
        visible_by_key = {(cast(str, group["vendor"]), cast(str, group["advisory_id"])): group
                          for group in visible}
        catalog_names: dict[tuple[str, str], list[str]] = {}
        cves_by_open_advisory: dict[tuple[str, str], set[str]] = {}
        cves_by_open_pair: dict[tuple[UUID, tuple[str, str]], set[str]] = {}

        def record_cves(asset: UUID, key: tuple[str, str], cves: set[str]) -> None:
            cves_by_open_advisory.setdefault(key, set()).update(cves)
            if group_by == "remediation":
                cves_by_open_pair[asset, key] = cves
        ordered_keys = sorted(set(visible_by_key) | open_keys)
        for start in range(0, len(ordered_keys), 100):
            keys = ordered_keys[start:start + 100]
            current_revisions = connection.execute(select(
                AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                AdvisoryRevision.raw_evidence, AdvisoryRevision.source_url, AdvisoryRevision.content_sha256,
                AdvisoryRevision.published_date, AdvisoryRevision.updated_date,
            ).where(tuple_(AdvisoryRevision.vendor,
                           AdvisoryRevision.vendor_advisory_id).in_(keys))
                .distinct(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id)
                .order_by(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                          *advisory_revision_order())).mappings().all()
            ratings = ratings_for_revisions(connection, {
                (revision["vendor"], revision["vendor_advisory_id"], revision["content_sha256"])
                for revision in current_revisions if revision["vendor"] == "fortinet"
            })
            for revision in current_revisions:
                key = (revision["vendor"], revision["vendor_advisory_id"])
                group = groups[key]
                description = ratings.get((*key, revision["content_sha256"]))
                group["published_date"] = revision["published_date"]
                group["updated_date"] = revision["updated_date"]
                try:
                    if cvelist.is_cvelist(revision["source_url"]):
                        record = cvelist.parse(revision["raw_evidence"], revision["source_url"])
                        info = cvelist.metadata(record, key[0])
                        products_cve = info["affected_products"]
                        group.update(title=info["title"], cves=info["cves"],
                                     affected_products=products_cve[:30],
                                     advisory_severity=info["advisory_severity"],
                                     source_incomplete=info["source_incomplete"])
                        catalog_names[key] = products_cve
                        grade = info["advisory_severity"]
                        matched = False
                        for row_asset_id, digest, _, _, _ in affected_evidence.get(key, []):
                            if digest == revision["content_sha256"]:
                                matched = True
                                if (row_asset_id, key) in open_pairs:
                                    record_cves(row_asset_id, key, {record.cve})
                                if grade:
                                    record_asset_severity(row_asset_id, [{"severity": grade}])
                                    if group_by == "remediation":
                                        action_scores[row_asset_id, key] = grade
                        group["matched_severity"] = grade if matched else None
                        continue
                    if direct.is_source(key[0], revision["source_url"]):
                        document = direct.read(key[0], revision["raw_evidence"], revision["source_url"],
                                               expected_digest=revision["content_sha256"], expected_id=key[1])
                        info = direct.describe(key[0], document)
                        products = info["affected_products"]
                        group.update(title=info["title"], cves=info["cves"], affected_products=products,
                                     advisory_severity=info["advisory_severity"],
                                     source_incomplete=info["source_incomplete"],
                                     source_format=info["source_format"])
                        catalog_names[key] = products
                        positive = direct.positive_map(key[0], document)
                        direct_grades: list[str] = []
                        for row_asset_id, digest, _, _, pointers in affected_evidence.get(key, []):
                            if digest != revision["content_sha256"]:
                                continue
                            if (row_asset_id, key) in open_pairs:
                                record_cves(row_asset_id, key,
                                            {cve for p in pointers for cve in positive.get(p, ())})
                            scores = direct.scores_for(key[0], document, pointers)
                            record_asset_severity(row_asset_id, scores)
                            direct_grades.extend(score["severity"] for score in scores)
                            if group_by == "remediation" and scores:
                                action_scores[row_asset_id, key] = max(
                                    (score["severity"] for score in scores), key=SEVERITY_RANK.__getitem__)
                        group["matched_severity"] = max(
                            direct_grades, key=SEVERITY_RANK.__getitem__, default=None)
                        continue
                    if key[0] == "microsoft":
                        from beacon.windows import PRODUCTS, advisory_rating, rating

                        doc = json.loads(revision["raw_evidence"])
                        products_ms = [PRODUCTS[p] for p, item in doc["products"].items()
                                       if item["statuses"] == ["Known Affected"]]
                        severity, _ = advisory_rating(doc)
                        group.update(title=doc["title"], cves=[key[1]], affected_products=products_ms,
                                     advisory_severity=severity)
                        catalog_names[key] = products_ms
                        grades: list[str] = []
                        for row_asset_id, digest, product_ms, _, _ in affected_evidence.get(key, []):
                            if digest == revision["content_sha256"] and (row_asset_id, key) in open_pairs:
                                record_cves(row_asset_id, key, {key[1]})
                                grade, _ = rating(doc["products"].get(product_ms, {}))
                                if grade:
                                    grades.append(grade)
                        group["matched_severity"] = max(grades, key=SEVERITY_RANK.__getitem__, default=None)
                        continue
                    if key[0] == "cisco":
                        metadata = cisco_finding_metadata(revision["raw_evidence"], key[1])
                        products, source_severity = cisco_catalog_metadata(
                            metadata, limit=None if include_unassessed else 30,
                        )
                        if include_unassessed:
                            catalog_names[key] = products
                        group["title"] = metadata.title
                        group["cves"] = sorted(set(metadata.cves.values()))[:20]
                        group["affected_products"] = products[:30]
                        group["advisory_severity"] = source_severity
                        severities: list[str] = []
                        for row_asset_id, digest, matched_product, _, pointers in affected_evidence.get(
                            key, [],
                        ):
                            if digest != revision["content_sha256"]:
                                continue
                            if (row_asset_id, key) in open_pairs:
                                indices = cisco_matched_cve_indices(metadata, matched_product, pointers)
                                record_cves(row_asset_id, key, {
                                    metadata.cves[index] for index in indices if index in metadata.cves
                                })
                            if matched_product == "meraki_ms":
                                continue
                            matching_scores = cisco_matched_cvss(metadata.entries, metadata.cves, pointers)
                            record_asset_severity(row_asset_id, matching_scores)
                            if group_by == "remediation" and matching_scores:
                                action_scores[row_asset_id, key] = max(
                                    (cast(str, value["severity"]) for value in matching_scores),
                                    key=SEVERITY_RANK.__getitem__,
                                )
                            severities.extend(cast(str, score["severity"]) for score in matching_scores)
                        group["matched_severity"] = max(
                            severities, key=SEVERITY_RANK.__getitem__, default=None,
                        )
                        continue
                    if revision["source_url"].startswith(CVRF_URL_PREFIX):
                        cvrf = normalize_cvrf(revision["raw_evidence"], revision["source_url"])
                        group["title"] = cvrf.title
                        group["cves"] = cvrf.cves()[:20]
                        products = cvrf.affected_products(limit=None if include_unassessed else 30)
                        if include_unassessed:
                            catalog_names[key] = products
                        group["affected_products"] = products[:30]
                        group["source_incomplete"] = not cvrf.vulnerabilities
                        group["advisory_severity"], _ = complete_vendor_ratings(
                            None, cvrf.base_score, description, ambiguous_score=cvrf.ambiguous_base_score,
                        )
                        for row_asset_id, digest, _, _, pointers in affected_evidence.get(key, []):
                            if digest == revision["content_sha256"] and (row_asset_id, key) in open_pairs:
                                record_cves(row_asset_id, key, set(cvrf.cves(set(pointers))))
                        continue
                    parsed = normalize_csaf(revision["raw_evidence"], revision["source_url"])
                    group["title"] = parsed["title"]
                    entries = cast(list[dict[str, object]], parsed["entries"])
                    group["cves"] = sorted({cast(str, entry["cve"]) for entry in entries
                                            if isinstance(entry.get("cve"), str)})[:20]
                    products = affected_product_names(
                        revision["raw_evidence"], entries, limit=None if include_unassessed else 30,
                    ) if key[0] == "fortinet" else []
                    if include_unassessed:
                        catalog_names[key] = products
                    group["affected_products"] = products[:30]
                    source_severity = advisory_severity(entries)
                    if source_severity is None and description:
                        source_severity, _ = complete_vendor_ratings(
                            None, None, description,
                        )
                    if source_severity:
                        group["advisory_severity"] = source_severity
                    severities = []
                    evidence = affected_evidence.get(key, [])
                    remedies = vendor_remediations(parsed) if group_by == "remediation" else None
                    for row_asset_id, digest, asset_product, platform, pointers in evidence:
                        if digest != revision["content_sha256"]:
                            continue
                        if (row_asset_id, key) in open_pairs:
                            indices = _fortinet_affected_indices(pointers)
                            record_cves(row_asset_id, key, {
                                cast(str, entry["cve"]) for index in indices if index < len(entries)
                                if isinstance((entry := entries[index]).get("cve"), str)
                            })
                        matching_scores = matched_cvss_scores(entries, asset_product, platform, pointers)
                        record_asset_severity(row_asset_id, matching_scores)
                        if remedies is not None and (row_asset_id, key) in open_pairs:
                            device = action_devices[row_asset_id]
                            minimum = vendor_minimum(parsed, asset_product, cast(str, device["version"]),
                                                     platform, cast(str | None, device["edition"]), pointers,
                                                     remedies)
                            if minimum:
                                action_minimums[row_asset_id, key] = minimum
                            if matching_scores:
                                action_scores[row_asset_id, key] = max(
                                    (cast(str, value["severity"]) for value in matching_scores),
                                    key=SEVERITY_RANK.__getitem__,
                                )
                        severities.extend(cast(str, score["severity"]) for score in matching_scores)
                    group["matched_severity"] = (max(
                        severities, key=lambda value: SEVERITY_RANK[value])
                                                 if severities else None)
                    if not entries:
                        group["source_incomplete"] = True
                except direct.SOURCE_ERRORS:
                    group["source_incomplete"] = True
                    continue
        snapshot = connection.scalar(select(KevSnapshot.released_at).order_by(
            KevSnapshot.released_at.desc(),
        ).limit(1))
        matching_kev = matched_kev_entries(connection, set().union(*cves_by_open_advisory.values()))
        kev_groups = 0
        for key, cves in cves_by_open_advisory.items():
            matching_cves = sorted(cves.intersection(matching_kev))
            if matching_cves:
                groups[key]["open_kev_cves"] = matching_cves[:20]
                kev_groups += 1
        metrics["kev_open_advisories"] = kev_groups if snapshot is not None else None
        metrics["kev_catalog_released_at"] = snapshot

        if include_unassessed:
            # Facets describe source-listed products independently of group filters.
            source_products = sorted({
                (source_vendor, name)
                for (source_vendor, _advisory_id), names in catalog_names.items()
                for name in names
                if 1 <= len(name) <= 120 and name == name.strip() and "\x00" not in name
            })
            metrics["product_options"] = [
                {"vendor": source_vendor, "product": name}
                for source_vendor, name in source_products[:500]
            ]
            metrics["product_options_truncated"] = len(source_products) > 500
            visible = [group for group in visible if has_decision(group)
                       and (not uncertain_only or uncertainty(group) > 0)]
            if catalog_products:
                selected_products = set(catalog_products)
                visible = [
                    group for group in visible
                    if any((cast(str, group["vendor"]), name) in selected_products
                           for name in catalog_names.get((cast(str, group["vendor"]),
                                                         cast(str, group["advisory_id"])), []))
                ]
        sign = -1 if direction == "desc" else 1
        if grouped_actions:
            work: dict[tuple[str | None, ...], WorkAction] = {}
            for asset, key in sorted(open_pairs):
                target_device = grouped_devices[asset]
                minimum = action_minimums.get((asset, key))
                cves = cves_by_open_pair.get((asset, key), set())
                work_bucket = target_device.group_key(minimum, *key)
                work.setdefault(work_bucket, WorkAction(work_bucket, minimum)).add(
                    target_device, ActionFinding(
                        *key, cast(str | None, groups[key].get("title")), action_progress[asset, key],
                        action_scores.get((asset, key)), bool(cves.intersection(matching_kev)),
                        frozenset(cves),
                    ),
                )
            if work_id is not None:
                rows = [action for action in work.values() if action.id == work_id]
            else:
                rows = [action for action in work.values() if action.matches(search or "")
                        and severity in (None, action.severity or "UNRATED")]
                def priority(action: WorkAction) -> tuple[int, int, str]:
                    level = SEVERITY_RANK.get(action.severity or "", -1)
                    value = {"priority": int(action.kev), "severity": level,
                             "open": len(action.devices)}[sort]
                    return sign * value, -level, action.id

                rows.sort(key=priority)
            work_page = rows[offset:offset + limit]
            _verified_action_progress(
                connection, scope.tenant_id, work_page, verified_candidates, grouped_devices,
            )
            rendered = [row.as_dict(work_id is not None, work_offset,
                                    str(work_device) if work_device else None, work_member_offset,
                                    work_limit, work_member_limit)
                        for row in work_page]
            return {"items": [], "work_actions": rendered, "total_groups": len(rows), **metrics}
        if group_by == "remediation":
            action_groups: dict[tuple[UUID, str, str], dict[str, object]] = {}
            needle = search.casefold() if search else ""
            searched_buckets: set[tuple[UUID, str, str]] = set()
            for asset, key in sorted(open_pairs):
                device = action_devices[asset]
                group = groups[key]
                minimum = action_minimums.get((asset, key))
                level = action_scores.get((asset, key))
                bucket = (asset, "minimum", minimum) if minimum else (asset, *key)
                search_fields = ("hostname", "site_name", "vendor", "product", "version")
                if needle and needle in " ".join((
                    *(str(device[field]) for field in search_fields),
                    *key, str(group.get("title") or ""), minimum or "",
                    *sorted(cves_by_open_pair.get((asset, key), set())),
                )).casefold():
                    searched_buckets.add(bucket)
                action = action_groups.setdefault(bucket, {
                    **{field: value for field, value in device.items() if field != "edition"},
                    "minimum": minimum, "advisories": [], "severity": None, "kev": False,
                })
                advisories = cast(list[dict[str, object]], action["advisories"])
                advisories.append({"vendor": key[0], "id": key[1], "title": group.get("title"),
                                   "workflow_state": action_progress[asset, key]})
                action["kev"] = bool(action["kev"] or cves_by_open_pair.get(
                    (asset, key), set(),
                ).intersection(matching_kev))
                if level and SEVERITY_RANK[level] > SEVERITY_RANK.get(cast(str, action["severity"]), -1):
                    action["severity"] = level

            def action_order(action: dict[str, object]) -> tuple[int, int, str]:
                level_rank = SEVERITY_RANK.get(cast(str, action["severity"]), -1)
                action_size = len(cast(list[object], action["advisories"]))
                value = {"priority": int(bool(action["kev"])), "severity": level_rank,
                         "open": action_size}[sort]
                return sign * value, -level_rank, cast(str, action["hostname"]).casefold()

            actions = sorted((
                action for bucket, action in action_groups.items()
                if (not needle or bucket in searched_buckets)
                and severity in (None, action["severity"] or "UNRATED")
            ), key=action_order)
            page = actions[offset:offset + limit]
            for action in page:
                members = cast(list[dict[str, object]], action["advisories"])
                action["advisory_count"] = len(members)
                states = [cast(str, item["workflow_state"]) for item in members]
                action["planned_count"] = states.count("PLANNED")
                action["awaiting_count"] = states.count("AWAITING_VERIFICATION")
                action["review_count"] = states.count("NEEDS_REVIEW")
                action["advisories"] = members[:20]
            return {"items": [], "actions": page, "total_groups": len(actions), **metrics}
        if group_by == "asset":
            assets = [group for group in asset_groups.values()
                      if (cast(int, group["uncertain_assessments"]) > 0 if uncertain_only
                          else include_unresolved or cast(int, group["affected_findings"]) > 0)
                      and has_decision(group)]
            if search is not None:
                assets = [group for group in assets if search.casefold() in " ".join(
                    str(group[field]) for field in ("hostname", "site_name", "vendor", "product", "version")
                ).casefold()]
            if severity is not None:
                assets = [group for group in assets
                          if cast(dict[str, int], group["severity_counts"])[severity] > 0]

            def asset_order(group: dict[str, object]) -> tuple[int, ...]:
                counts = cast(dict[str, int], group["severity_counts"])
                ordered = tuple(counts[label] for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"))
                primary = {"severity": ordered, "affected": (cast(int, group["affected_findings"]),),
                           "open": (cast(int, group["open_decisions"]),),
                           "uncertain": (cast(int, group["uncertain_assessments"]),)}[sort]
                return tuple(sign * value for value in primary)

            assets.sort(key=lambda group: (asset_order(group),
                                           -cast(int, group["open_decisions"]),
                                           cast(str, group["hostname"]).casefold(),
                                           cast(str, group["asset_id"])))
            return {"items": [], "assets": assets[offset:offset + limit],
                    "total_groups": len(assets), **metrics}
        if search is not None:
            needle = search.casefold()
            visible = [group for group in visible if needle in " ".join((
                cast(str, group["vendor"]), cast(str, group["advisory_id"]),
                cast(str, group.get("title") or ""),
                *cast(list[str], group.get("cves", [])),
                *(catalog_names.get((cast(str, group["vendor"]), cast(str, group["advisory_id"])), [])
                  if include_unassessed else cast(list[str], group.get("affected_products", []))),
            )).casefold()]
        if severity is not None:
            visible = [group for group in visible if (
                _overview_severity(group) is None if severity == "UNRATED"
                else _overview_severity(group) == severity)]
        def advisory_sort(group: dict[str, object]) -> tuple[bool, int]:
            if sort in ADVISORY_DATE_SORTS:
                day = cast(date | None, group.get(f"{sort}_date"))
                return day is None, 0 if day is None else sign * day.toordinal()
            return False, sign * {"priority": int(bool(group.get("open_kev_cves"))),
                           "severity": SEVERITY_RANK.get(_overview_severity(group) or "", -1),
                           "affected": cast(int, group["affected_assets"]),
                           "open": cast(int, group["open_decisions"]),
                           "uncertain": uncertainty(group)}[sort]

        visible.sort(key=lambda group: (
            sort == "severity" and direction == "desc" and not uncertain_only
            and cast(int, group["affected_assets"]) == 0,
            advisory_sort(group),
            -SEVERITY_RANK.get(_overview_severity(group) or "", -1),
            -cast(int, group["open_decisions"] if sort == "priority" else group["affected_assets"]),
            -cast(int, group["pending_recheck"]),
            cast(str, group["vendor"]), cast(str, group["advisory_id"]),
        ))
        if customer_report:
            active_count = int(connection.scalar(select(func.count()).select_from(Asset).where(
                Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None),
            *area_conditions,
            )) or 0)
            outstanding: list[dict[str, object]] = []
            remaining = review = fixed = completed = 0
            for group in visible:
                workflow_review = cast(int, group["workflow_review_assets"])
                requires_action = cast(int, group["open_decisions"]) - workflow_review
                requires_review = uncertainty(group) + workflow_review
                verified = cast(int, group["verified_fixed_assets"])
                remaining += requires_action
                review += requires_review
                fixed += verified
                completed += verified + cast(int, group["completed_decisions"])
                if requires_action or requires_review:
                    outstanding.append({
                        "id": group["advisory_id"], "title": group.get("title"),
                        "unresolved": requires_action, "review": requires_review,
                    })
            return {
                "customer": customer_name, "as_of": report_time, "active_devices": active_count,
                "unassessed_devices": active_count - len(assessed_assets),
                "unresolved": remaining, "review": review, "fixed": fixed,
                "accepted_risk": accepted_risk, "completed": completed,
                "outstanding_advisories": len(outstanding), "advisories": outstanding[:10],
            }
        page = visible[offset:offset + limit]
        for group in page:
            key = (cast(str, group["vendor"]), cast(str, group["advisory_id"]))
            group["site_impact"] = sorted((site for site in site_impacts.get(key, {}).values()
                if cast(int, site["affected_assets"]) or cast(int, site["uncertain_assets"])),
                key=lambda site: (-cast(int, site["affected_assets"]),
                                  -cast(int, site["uncertain_assets"]),
                                  cast(str, site["site_name"]).casefold(),
                                  cast(str, site["site_id"])))
        page_by_key = {(cast(str, group["vendor"]), cast(str, group["advisory_id"])): group
                       for group in page}
        if page_by_key:
            revisions = connection.execute(select(
                AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                AdvisoryRevision.raw_evidence, AdvisoryRevision.source_url,
                AdvisoryRevision.content_sha256,
            ).where(tuple_(AdvisoryRevision.vendor,
                           AdvisoryRevision.vendor_advisory_id).in_(page_by_key))
                .distinct(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id)
                .order_by(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                          *advisory_revision_order())).mappings()
            for revision in revisions:
                key = (revision["vendor"], revision["vendor_advisory_id"])
                group = page_by_key[key]
                group["revision_sha256"] = revision["content_sha256"]
                group["source_export_url"] = revision["source_url"]
                try:
                    if cvelist.is_cvelist(revision["source_url"]):
                        record = cvelist.parse(revision["raw_evidence"], revision["source_url"])
                        info = cvelist.metadata(record, key[0])
                        group["advisory_description"] = info["vendor_summary"]
                        group["affected_version_groups"] = info["affected_version_groups"]
                        group["source_url"] = revision["source_url"]
                        continue
                    if direct.is_source(key[0], revision["source_url"]):
                        info = direct.metadata(key[0], revision["raw_evidence"], revision["source_url"],
                                               expected_digest=revision["content_sha256"], expected_id=key[1])
                        group["advisory_description"] = info["vendor_summary"]
                        group["affected_version_groups"] = info["affected_version_groups"]
                        group["source_url"] = revision["source_url"]
                        continue
                    if key[0] == "cisco":
                        metadata = cisco_finding_metadata(revision["raw_evidence"], key[1])
                        group["advisory_description"] = metadata.summary
                        group["affected_version_groups"] = cisco_affected_version_groups(metadata)
                        group["source_url"] = revision["source_url"]
                        continue
                    if revision["source_url"].startswith(CVRF_URL_PREFIX):
                        cvrf = normalize_cvrf(revision["raw_evidence"], revision["source_url"])
                        group["affected_version_groups"] = cvrf_affected_versions(cvrf)
                        group["source_url"] = f"https://fortiguard.fortinet.com/psirt/{key[1]}"
                        continue
                    parsed = normalize_csaf(revision["raw_evidence"], revision["source_url"])
                    entries = cast(list[dict[str, object]], parsed["entries"])
                    if key[0] == "fortinet":
                        group["affected_version_groups"] = fortinet_affected_versions(entries)
                    group["descriptions"] = (reference_descriptions(entries, key[1])
                                             if key[0] == "fortinet" else [])
                    group["source_url"] = (f"https://fortiguard.fortinet.com/psirt/{key[1]}"
                                           if key[0] == "fortinet" else None)
                except direct.SOURCE_ERRORS:
                    pass
            description_keys = {(cast(str, group["vendor"]), cast(str, group["advisory_id"]),
                                 cast(str, group["revision_sha256"])) for group in page
                                if "revision_sha256" in group}
            descriptions = descriptions_for_revisions(connection, description_keys)
            for group in page:
                key = (cast(str, group["vendor"]), cast(str, group["advisory_id"]))
                group.setdefault("title", None)
                revision_hash = group.get("revision_sha256")
                description = descriptions.get((*key, cast(str, revision_hash))) if revision_hash else None
                if description:
                    group["advisory_description"] = description["text"]
                else:
                    group.setdefault("advisory_description", None)
                group["component"] = description["component"] if description else None
                group.setdefault("matched_severity", None)
        return {"items": page, "total_groups": len(visible), **metrics}
