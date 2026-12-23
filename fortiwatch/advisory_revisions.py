"""Consistent evidence precedence for advisory reads and evaluation jobs."""

from datetime import datetime

from sqlalchemy import case, or_
from sqlalchemy.sql.elements import ColumnElement

from fortiwatch.csaf import EMPTY_VULNERABILITIES, MISSING_VULNERABILITIES
from fortiwatch.db import AdvisoryRevision


def empty_fortinet_csaf() -> ColumnElement[bool]:
    return (AdvisoryRevision.vendor == "fortinet") & or_(
        AdvisoryRevision.issues.contains([MISSING_VULNERABILITIES]),
        AdvisoryRevision.issues.contains([EMPTY_VULNERABILITIES]),
    )


def advisory_revision_order() -> tuple[ColumnElement[int], ColumnElement[datetime], ColumnElement[str]]:
    return (
        case((empty_fortinet_csaf(), 0), else_=1).desc(),
        AdvisoryRevision.imported_at.desc(),
        AdvisoryRevision.content_sha256.desc(),
    )
