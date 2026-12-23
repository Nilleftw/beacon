"""Recognize strictly metadata-only revisions; never infer equivalence from dates."""
from __future__ import annotations

import json

from fortiwatch.fortinet import no_duplicate_keys

_METADATA_FIELDS = frozenset({"version", "current_release_date", "revision_history"})


def routine_csaf_revision(previous: bytes, current: bytes) -> bool:
    """Treat only a tracking version/date/history change as routine."""
    def material(raw: bytes) -> dict[str, object] | None:
        doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
        if not isinstance(doc, dict):
            return None
        meta = doc.get("document")
        if not isinstance(meta, dict) or meta.get("csaf_version") != "2.0":
            return None
        tracking = meta.get("tracking")
        if not isinstance(tracking, dict) or not tracking.get("id"):
            return None
        meta["tracking"] = {key: value for key, value in tracking.items() if key not in _METADATA_FIELDS}
        return doc

    try:
        old, new = material(previous), material(current)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return False
    return old is not None and new is not None and old == new
