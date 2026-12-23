"""Backfill vendor release days from stored, validated advisory evidence."""

from typing import cast

import sqlalchemy as sa
from alembic import op

from fortiwatch.advisory_dates import AdvisoryDates, advisory_dates, csaf_dates
from fortiwatch.cisco_source import BASE_URL, cisco_tracking, valid_path
from fortiwatch.csaf import normalize_csaf
from fortiwatch.cvrf import CVRF_URL_PREFIX, normalize_cvrf

revision = "0029_advisory_dates"
down_revision = "0028_fortinet_history_health"
branch_labels = None
depends_on = None


def _archived_dates(vendor: str, advisory_id: str, source_url: str, raw: bytes) -> AdvisoryDates:
    try:
        if vendor == "cisco" and source_url.startswith(BASE_URL):
            path = source_url.removeprefix(BASE_URL)
            valid_path(path)
            name = path.rsplit("/", 1)[1].removesuffix(".json")
            if advisory_id.lower() == name:
                return csaf_dates(cisco_tracking(raw, name)[1])
        if vendor == "fortinet":
            if source_url.startswith(CVRF_URL_PREFIX):
                advisory = normalize_cvrf(raw, source_url)
                if advisory.advisory_id == advisory_id:
                    return advisory_dates(advisory.initial_release_date, advisory.current_release_date,
                                          allow_naive=True)
            else:
                normalized = normalize_csaf(raw, source_url)
                if normalized["advisory_id"] == advisory_id:
                    return csaf_dates(cast(dict[str, object], normalized["tracking"]), allow_naive=True)
    except (ValueError, RecursionError):
        pass
    return AdvisoryDates(None, None)


def upgrade() -> None:
    op.add_column("advisory_revisions", sa.Column("published_date", sa.Date()))
    op.add_column("advisory_revisions", sa.Column("updated_date", sa.Date()))
    connection = op.get_bind()
    # ADD COLUMN holds an exclusive lock until commit. Only the two new columns
    # are written in this transaction, and the original guard is restored before commit.
    op.execute("ALTER TABLE advisory_revisions DISABLE TRIGGER advisory_revision_immutable")
    update = sa.text("""
        UPDATE advisory_revisions SET published_date = :published, updated_date = :updated
        WHERE vendor = :vendor AND vendor_advisory_id = :advisory_id AND content_sha256 = :digest
    """)
    with connection.execute(sa.text("""
        SELECT vendor, vendor_advisory_id, content_sha256, source_url, raw_evidence
        FROM advisory_revisions WHERE vendor IN ('fortinet', 'cisco')
    """).execution_options(yield_per=32)) as result:
        for rows in result.partitions(32):
            values = []
            for vendor, advisory_id, digest, source_url, raw in rows:
                published, updated = _archived_dates(vendor, advisory_id, source_url, raw)
                if published is not None or updated is not None:
                    values.append({"published": published, "updated": updated, "vendor": vendor,
                                   "advisory_id": advisory_id, "digest": digest})
            if values:
                connection.execute(update, values)
    op.execute("ALTER TABLE advisory_revisions ENABLE TRIGGER advisory_revision_immutable")


def downgrade() -> None:
    op.drop_column("advisory_revisions", "updated_date")
    op.drop_column("advisory_revisions", "published_date")
