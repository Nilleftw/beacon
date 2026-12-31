"""Shared vendor advisory schema; customer-owned data is not part of this slice."""

from __future__ import annotations

from datetime import date, datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    Computed,
    Date,
    DateTime,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Advisory(Base):
    __tablename__ = "advisories"

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AdvisoryRevision(Base):
    __tablename__ = "advisory_revisions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id"],
            ["advisories.vendor", "advisories.vendor_advisory_id"],
            name="fk_advisory_revision_identity",
        ),
        CheckConstraint("length(content_sha256) = 64", name="ck_advisory_revision_hash_length"),
        CheckConstraint("parse_status IN ('INCOMPLETE', 'PARSE_FAILED')", name="ck_revision_parse_status"),
    )

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    content_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_url: Mapped[str] = mapped_column(Text)
    raw_evidence: Mapped[bytes] = mapped_column(LargeBinary)
    parse_status: Mapped[str] = mapped_column(String(20))
    issues: Mapped[list[str]] = mapped_column(JSONB)
    published_date: Mapped[date | None] = mapped_column(Date)
    updated_date: Mapped[date | None] = mapped_column(Date)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AdvisoryProductScope(Base):
    """Derived revision-bound family evidence; never a negative version verdict."""
    __tablename__ = "advisory_product_scopes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_scope_revision",
        ),
        CheckConstraint("vendor IN ('fortinet', 'cisco', 'microsoft', 'juniper', 'palo_alto', 'ubiquiti', "
                        "'mikrotik', 'netgate', 'extreme', 'clavister', 'hpe')",
                        name="ck_scope_indexed_vendor"),
    )

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    revision_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    products: Mapped[list[str]] = mapped_column(JSONB)
    review_reason: Mapped[str | None] = mapped_column(String(40))


class AdvisoryDescription(Base):
    __tablename__ = "advisory_descriptions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_description_revision",
        ),
        CheckConstraint("length(content_sha256) = 64", name="ck_description_hash_length"),
        CheckConstraint("length(summary) BETWEEN 20 AND 4000", name="ck_description_summary_length"),
    )

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    revision_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    content_sha256: Mapped[str] = mapped_column(String(64))
    source_url: Mapped[str] = mapped_column(Text)
    summary: Mapped[str] = mapped_column(Text)
    raw_evidence: Mapped[bytes] = mapped_column(LargeBinary)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FortinetRatingEvidence(Base):
    """Reviewed PSIRT sidebar evidence, independent of any description."""

    __tablename__ = "fortinet_rating_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
        ),
        CheckConstraint("vendor = 'fortinet' AND length(content_sha256) = 64"),
        CheckConstraint("field IN ('severity', 'cvss_base_score')"),
    )

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    revision_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    content_sha256: Mapped[str] = mapped_column(String(64))
    source_url: Mapped[str] = mapped_column(Text)
    raw_evidence: Mapped[bytes] = mapped_column(LargeBinary)
    field: Mapped[str] = mapped_column(String(20))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class KevSnapshot(Base):
    __tablename__ = "kev_snapshots"
    __table_args__ = (CheckConstraint("length(sha256) = 64", name="ck_kev_snapshot_hash_length"),)

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_url: Mapped[str] = mapped_column(Text)
    catalog_version: Mapped[str] = mapped_column(String(80))
    released_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    raw_evidence: Mapped[bytes] = mapped_column(LargeBinary)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KevEntry(Base):
    __tablename__ = "kev_entries"
    __table_args__ = (
        ForeignKeyConstraint(["snapshot_sha256"], ["kev_snapshots.sha256"],
                             name="fk_kev_entry_snapshot"),
    )

    snapshot_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve: Mapped[str] = mapped_column(String(30), primary_key=True)
    date_added: Mapped[str] = mapped_column(String(10))
    vendor: Mapped[str] = mapped_column(Text)
    product: Mapped[str] = mapped_column(Text)
    ransomware_use: Mapped[str] = mapped_column(String(10))


class EpssSnapshot(Base):
    __tablename__ = "epss_snapshots"
    __table_args__ = (CheckConstraint("length(sha256) = 64", name="ck_epss_snapshot_hash_length"),)

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_url: Mapped[str] = mapped_column(Text)
    requested_cves: Mapped[list[str]] = mapped_column(JSONB)
    raw_evidence: Mapped[bytes] = mapped_column(LargeBinary)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EpssScore(Base):
    __tablename__ = "epss_scores"
    __table_args__ = (
        ForeignKeyConstraint(["snapshot_sha256"], ["epss_snapshots.sha256"],
                             name="fk_epss_score_snapshot"),
    )

    snapshot_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve: Mapped[str] = mapped_column(String(30), primary_key=True)
    epss: Mapped[str] = mapped_column(String(11))
    percentile: Mapped[str] = mapped_column(String(11))
    score_date: Mapped[date] = mapped_column(Date)


class Tenant(Base):
    __tablename__ = "tenants"
    __table_args__ = (
        UniqueConstraint("customer_code", name="uq_tenants_customer_code"),
        UniqueConstraint("cmdb_id", name="uq_tenants_cmdb_id"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    customer_code: Mapped[str | None] = mapped_column(String(80))
    cmdb_id: Mapped[str | None] = mapped_column(String(120))
    pilot_imported_by: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    responsible_team: Mapped[str | None] = mapped_column(String(120))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PrincipalGrant(Base):
    __tablename__ = "principal_grants"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_grant_tenant"),
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="ck_grant_role"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    principal_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    role: Mapped[str] = mapped_column(String(20))


class TeamRegistration(Base):
    __tablename__ = "team_registry"

    name: Mapped[str] = mapped_column(String(120), primary_key=True)
    created_by: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (
        CheckConstraint("length(name) > 0 AND name = btrim(name)", name="ck_team_registry_name"),
        Index("uq_team_registry_name_ci", func.lower(name), unique=True),
    )


class UserTeamMembership(Base):
    __tablename__ = "user_team_memberships"
    __table_args__ = (
        ForeignKeyConstraint(["team_name"], ["team_registry.name"], name="fk_user_team",
                             onupdate="CASCADE", ondelete="RESTRICT"),
        Index("ix_user_team_memberships_team", "team_name"),
    )

    directory_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    principal_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    team_name: Mapped[str] = mapped_column(String(120))


class MspGrant(Base):
    __tablename__ = "msp_grants"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst')", name="ck_msp_grant_role"),
    )

    principal_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    role: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Site(Base):
    __tablename__ = "sites"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_site_tenant"),
        UniqueConstraint("tenant_id", "name", name="uq_site_name_in_tenant"),
        UniqueConstraint("tenant_id", "site_code", name="uq_site_code_in_tenant"),
        CheckConstraint("""site_code IS NULL OR site_code COLLATE "C" ~ '^[A-Z0-9]{1,64}$'""",
                        name="ck_site_code_format"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    site_code: Mapped[str | None] = mapped_column(String(64))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_asset_tenant"),
        ForeignKeyConstraint(["tenant_id", "site_id"], ["sites.tenant_id", "sites.id"],
                             name="fk_asset_site_in_tenant"),
        UniqueConstraint("tenant_id", "site_id", "hostname", name="uq_asset_hostname_in_site"),
        UniqueConstraint("tenant_id", "external_id", name="uq_asset_external_id_in_tenant"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    site_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    hostname: Mapped[str] = mapped_column(String(253))
    vendor: Mapped[str] = mapped_column(String(40))
    product: Mapped[str] = mapped_column(String(80))
    version: Mapped[str] = mapped_column(String(80))
    platform: Mapped[str | None] = mapped_column(String(40))
    edition: Mapped[str | None] = mapped_column(String(80))
    model: Mapped[str | None] = mapped_column(String(80))
    observed_model: Mapped[str | None] = mapped_column(String(80))
    last_verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    responsible_team: Mapped[str | None] = mapped_column(String(120))
    customer_name: Mapped[str | None] = mapped_column(String(120))
    external_id: Mapped[str | None] = mapped_column(String(120))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AssetObservation(Base):
    __tablename__ = "asset_observations"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id", "asset_id"], ["assets.tenant_id", "assets.id"],
                             name="fk_asset_observation_asset_in_tenant"),
        CheckConstraint("source IN ('MANUAL', 'NETBOX')", name="ck_asset_observation_source"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    actor_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    source: Mapped[str] = mapped_column(String(20))
    old_version: Mapped[str] = mapped_column(String(80))
    new_version: Mapped[str] = mapped_column(String(80))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id", "asset_id"], ["assets.tenant_id", "assets.id"],
                             name="fk_finding_asset_in_tenant"),
        ForeignKeyConstraint(["vendor", "vendor_advisory_id"],
                             ["advisories.vendor", "advisories.vendor_advisory_id"],
                             name="fk_finding_advisory"),
        ForeignKeyConstraint(["vendor", "vendor_advisory_id", "latest_revision_sha256"],
                             ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
                              "advisory_revisions.content_sha256"],
                             name="fk_finding_revision"),
        CheckConstraint("match_state IN ('AFFECTED', 'NOT_AFFECTED', 'UNKNOWN')",
                        name="ck_finding_match_state"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    latest_revision_sha256: Mapped[str] = mapped_column(String(64))
    latest_asset_fingerprint: Mapped[str] = mapped_column(String(64))
    match_state: Mapped[str] = mapped_column(String(20))
    exposure_state: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    evidence_pointers: Mapped[list[str]] = mapped_column(JSONB)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FindingAssignmentEvent(Base):
    """Assignment changes survive finding removal without blocking inventory cleanup."""

    __tablename__ = "finding_assignment_events"

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    revision: Mapped[int] = mapped_column(primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    actor_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    actor_label: Mapped[str] = mapped_column(String(256))
    previous_assignee_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    previous_label: Mapped[str | None] = mapped_column(String(256))
    assignee_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    assignee_label: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EvaluationHistory(Base):
    __tablename__ = "evaluation_history"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            ["findings.tenant_id", "findings.asset_id", "findings.vendor", "findings.vendor_advisory_id"],
            name="fk_evaluation_finding_in_tenant",
        ),
        ForeignKeyConstraint(["vendor", "vendor_advisory_id", "revision_sha256"],
                             ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
                              "advisory_revisions.content_sha256"],
                             name="fk_evaluation_revision"),
        UniqueConstraint(
            "tenant_id", "asset_id", "vendor", "vendor_advisory_id",
            "revision_sha256", "asset_fingerprint", name="uq_evaluation_inputs",
        ),
        CheckConstraint("match_state IN ('AFFECTED', 'NOT_AFFECTED', 'UNKNOWN')",
                        name="ck_history_match_state"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    vendor: Mapped[str] = mapped_column(String(40))
    vendor_advisory_id: Mapped[str] = mapped_column(String(64))
    revision_sha256: Mapped[str] = mapped_column(String(64))
    asset_fingerprint: Mapped[str] = mapped_column(String(64))
    match_state: Mapped[str] = mapped_column(String(20))
    exposure_state: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    evidence_pointers: Mapped[list[str]] = mapped_column(JSONB)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class WorkflowEvent(Base):
    __tablename__ = "workflow_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            ["findings.tenant_id", "findings.asset_id", "findings.vendor", "findings.vendor_advisory_id"],
            name="fk_workflow_finding_in_tenant",
        ),
        CheckConstraint(
            "state IN ('INVESTIGATING', 'PLANNED', 'RESOLVED', 'ACCEPTED_RISK', 'NOT_APPLICABLE', "
            "'AWAITING_VERIFICATION')",
            name="ck_workflow_state",
        ),
        CheckConstraint("length(reason) BETWEEN 1 AND 2000", name="ck_workflow_reason"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    vendor: Mapped[str] = mapped_column(String(40))
    vendor_advisory_id: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(24))
    reason: Mapped[str] = mapped_column(Text)
    actor_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    revision_sha256: Mapped[str] = mapped_column(String(64))
    asset_fingerprint: Mapped[str] = mapped_column(String(64))
    ticket_reference: Mapped[str | None] = mapped_column(String(200))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class NotificationOutbox(Base):
    __tablename__ = "notification_outbox"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "asset_id", "vendor", "vendor_advisory_id"],
            ["findings.tenant_id", "findings.asset_id", "findings.vendor", "findings.vendor_advisory_id"],
            name="fk_outbox_finding_in_tenant",
        ),
        ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_outbox_revision",
        ),
        UniqueConstraint(
            "tenant_id", "asset_id", "vendor", "vendor_advisory_id",
            "event_type", "revision_sha256", "asset_fingerprint",
            name="uq_outbox_event_identity",
        ),
        CheckConstraint("length(asset_fingerprint) = 64", name="ck_outbox_asset_fingerprint_length"),
        CheckConstraint("event_type IN ('NEW_AFFECTED', 'REOPENED_AFFECTED', "
                        "'SEVERITY_ESCALATED', 'VENDOR_GUIDANCE_CHANGED')",
                        name="ck_outbox_event_type"),
        CheckConstraint("status IN ('PENDING', 'RUNNING', 'DELIVERED', 'FAILED')",
                        name="ck_outbox_status"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    vendor: Mapped[str] = mapped_column(String(40))
    vendor_advisory_id: Mapped[str] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(30))
    revision_sha256: Mapped[str] = mapped_column(String(64))
    asset_fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), default="PENDING")
    attempts: Mapped[int] = mapped_column(default=0)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_error_type: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"
    __table_args__ = (
        CheckConstraint("source IN ('FORTINET_CURRENT_RSS', 'CISCO_IOS_XE', "
                        "'FORTINET_HISTORY', 'MSRC', 'CVE_LIST_LAB', 'HPE_NATIVE', 'NETGATE_NATIVE')",
                        name="ck_ingestion_source"),
        CheckConstraint("status IN ('COMPLETE', 'PARTIAL', 'FAILED', 'PENDING')", name="ck_ingestion_status"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    source: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20))
    discovered: Mapped[int] = mapped_column()
    attempted: Mapped[int] = mapped_column()
    imported: Mapped[int] = mapped_column()
    failure_count: Mapped[int] = mapped_column()
    pending_count: Mapped[int | None] = mapped_column()
    limit_requested: Mapped[int] = mapped_column()
    error_type: Mapped[str | None] = mapped_column(String(120))
    coverage_details: Mapped[dict[str, object] | None] = mapped_column(JSONB)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EvaluationJob(Base):
    __tablename__ = "evaluation_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"], ["assets.tenant_id", "assets.id"],
            name="fk_job_asset_in_tenant",
        ),
        ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id"],
            ["advisories.vendor", "advisories.vendor_advisory_id"],
            name="fk_job_advisory",
        ),
        UniqueConstraint(
            "tenant_id", "asset_id", "vendor", "vendor_advisory_id",
            name="uq_evaluation_job_identity",
        ),
        CheckConstraint("status IN ('PENDING', 'RUNNING', 'DONE', 'FAILED')",
                        name="ck_evaluation_job_status"),
        CheckConstraint("attempts BETWEEN 0 AND 3", name="ck_evaluation_job_attempts"),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    vendor: Mapped[str] = mapped_column(String(40))
    vendor_advisory_id: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20))
    attempts: Mapped[int] = mapped_column(default=0)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_error_type: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


MODEL_NAME_KEY = "lower(btrim(regexp_replace(name, '[[:space:]]+', ' ', 'g')))"


class DeviceModel(Base):
    __tablename__ = "device_models"
    __table_args__ = (
        UniqueConstraint("vendor", "family", "key", name="uq_device_model_canonical_name"),
    )

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    family: Mapped[str] = mapped_column(String(80), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    key: Mapped[str] = mapped_column(String(80), Computed(MODEL_NAME_KEY))
    inventory_only: Mapped[bool] = mapped_column(server_default="false")
    lifecycle_lookup_after: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), server_default=text("now() + interval '15 minutes'"),
    )


class DeviceModelName(Base):
    __tablename__ = "device_model_names"
    __table_args__ = (
        ForeignKeyConstraint(
            ["vendor", "family", "model_id"],
            ["device_models.vendor", "device_models.family", "device_models.id"],
            name="fk_device_model_name",
        ),
        CheckConstraint("length(key) > 0", name="ck_nonempty_device_model_name"),
    )

    vendor: Mapped[str] = mapped_column(String(40), primary_key=True)
    family: Mapped[str] = mapped_column(String(80), primary_key=True)
    key: Mapped[str] = mapped_column(String(80), Computed(MODEL_NAME_KEY), primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    model_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    inventory_only: Mapped[bool] = mapped_column(server_default="false")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_audit_tenant"),
        CheckConstraint(
            "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', "
            "'LOGIN_SUCCEEDED', 'LOGOUT_SUCCEEDED', 'LOGIN_FAILED', 'LOGIN_FAILURES_SUPPRESSED', "
            "'LOGIN_POLICY_CHANGED', 'SESSION_POLICY_CHANGED', "
            "'SMTP_SETTINGS_CHANGE_REQUESTED', 'SMTP_SETTINGS_CHANGED', 'SMTP_SETTINGS_CHANGE_FAILED', "
            "'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
            "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
            "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
            "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', "
            "'SITE_REMOVED', 'ASSET_REMOVED', 'ASSET_CUSTOMER_CHANGED', "
            "'CUSTOMER_CREATED', 'CUSTOMER_RENAMED', 'SITE_DECOMMISSIONED', 'SITE_DELETED', "
            "'CUSTOMER_RETIRED', 'CUSTOMER_RESTORED', 'CUSTOMER_REMOVED', 'SITE_ID_CHANGED', "
            "'ACCOUNT_CREATED', 'ACCOUNT_BLOCKED', 'ACCOUNT_PASSWORD_RESET', "
            "'ACCOUNT_PASSWORD_CHANGED', 'ACCOUNT_ROLES_CHANGED', 'ACCOUNT_ROLE_CREATED', "
            "'DEVICE_MODEL_ADDED', 'DEVICE_MODEL_RENAMED', 'DEVICE_MODEL_REPLACED', "
            "'DEVICE_MODEL_REMOVED', 'DEVICE_MODEL_CORRECTED', "
            "'ACCOUNT_RECOVERY_EMAIL_VERIFIED', 'ACCOUNT_PASSWORD_RECOVERED', "
            "'ACCOUNT_UNBLOCKED', 'ACCOUNT_REMOVED', 'ACCOUNT_EDITED', 'ACCOUNT_RECOVERY_REQUESTED', "
            "'BACKUP_START_REQUESTED', 'BACKUP_DOWNLOAD_REQUESTED', 'BACKUP_CANCEL_REQUESTED', "
            "'ACCOUNT_TEAM_CHANGED', 'BACKUP_REQUESTED', 'ACCOUNT_API_ACCESS_CHANGED', "
            "'API_TOKEN_CREATED', 'API_TOKEN_REVOKED', 'API_TOKEN_WRITE_REQUESTED', "
            "'NOTIFICATION_SETTINGS_CHANGED', "
            "'NOTIFICATION_CONTACT_CREATED', 'NOTIFICATION_CONTACT_CHANGED', 'NOTIFICATION_CONTACT_REMOVED', "
            "'NOTIFICATION_CONTACT_VERIFY_REQUESTED', 'NOTIFICATION_CONTACT_VERIFIED', "
            "'NOTIFICATION_CONTACT_UNSUBSCRIBED', 'ACCOUNT_INVITATION_REQUESTED', "
            "'ACCOUNT_INVITATION_CANCELLED', 'ACCOUNT_INVITATION_REDEEMED', "
            "'VENDOR_MODULE_ENABLED', 'VENDOR_MODULE_DISABLED', 'ADVISORY_HISTORY_CHANGED', "
            "'VENDOR_PRODUCTS_CHANGED', 'CVE_ARCHIVE_RESYNC_REQUESTED')",
            name="ck_audit_action",
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    actor_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    action: Mapped[str] = mapped_column(String(40))
    object_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    principal_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    entra_tenant_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    entra_username: Mapped[str | None] = mapped_column(String(256))
    entra_account_label: Mapped[str | None] = mapped_column(String(131))
    entra_app_role: Mapped[str | None] = mapped_column(String(20))
    entra_refresh_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    entra_idle_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entra_role_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entra_refresh_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entra_refresh_claim: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    csrf_hash: Mapped[str] = mapped_column(String(64))
    oauth_state_hash: Mapped[str | None] = mapped_column(String(64))
    selected_customer_tenant_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    nonce: Mapped[str | None] = mapped_column(String(256))
    absolute_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    idle_timeout_minutes: Mapped[int | None] = mapped_column()
    last_activity_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    code_verifier: Mapped[str | None] = mapped_column(String(128))
    oauth_consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EntraAssignmentProfile(Base):
    """Last verified display identity; current grants still control eligibility."""

    __tablename__ = "entra_assignment_profiles"

    entra_tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    principal_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    display_name: Mapped[str | None] = mapped_column(String(256))
    account_handle: Mapped[str | None] = mapped_column(String(256))
    last_verified_role: Mapped[str | None] = mapped_column(String(20))
    comment: Mapped[str | None] = mapped_column(String(80))

    __table_args__ = (
        CheckConstraint("last_verified_role IS NULL OR last_verified_role IN ('admin', 'analyst', 'viewer')",
                        name="ck_entra_profile_verified_role"),
    )


class ManagedLocalAccount(Base):
    __tablename__ = "managed_local_accounts"

    principal_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    roles: Mapped[list[str]] = mapped_column(ARRAY(String(40)))
    blocked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    temporary_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    comment: Mapped[str | None] = mapped_column(String(240))
    recovery_email_hint: Mapped[str | None] = mapped_column(String(254))
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    api_access: Mapped[bool] = mapped_column(default=False)


class ManagedLocalRole(Base):
    __tablename__ = "managed_local_roles"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    permissions: Mapped[list[str]] = mapped_column(ARRAY(String(40)))
