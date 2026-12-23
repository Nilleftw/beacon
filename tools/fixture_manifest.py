"""Reproduce fixture hashes and measured grammar coverage (offline)."""

import json
from pathlib import Path

from fortiwatch.fortinet import normalize


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    entries = []
    for path in sorted((root / "tests/fixtures/official").glob("*.json")):
        result = normalize(path.read_bytes())
        entries.append({
            "path": str(path.relative_to(root)),
            "source_url": result["source_url"],
            "provenance": result["provenance"],
            "raw_sha256": result["raw_sha256"],
            "revision_sha256": result["revision_sha256"],
            "rule_statuses": [row["status"] for row in result["rules"]],
        })
    print(json.dumps(entries, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
