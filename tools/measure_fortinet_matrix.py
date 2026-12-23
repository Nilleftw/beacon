"""Measure the checked-in synthetic CMDB matrix against pinned, archived vendor CSAF bytes."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from fortiwatch.csaf import normalize_csaf
from fortiwatch.fortinet import INSTALLED_PRODUCT_ALIASES
from fortiwatch.matching import AssetSoftware, evaluate_csaf

FIXTURES = Path(__file__).resolve().parents[1] / "tests/fixtures/fortinet-matrix"
INVENTORY_LIMITS = {
    "unsupported canonical product",
    "FortiClient edition mapping is not verified",
    "platform or edition mapping is not verified for this product",
    "unsupported installed version or build",
}


def measure(archive: Path) -> dict[str, object]:
    """Never download, write to the archive, or query a deployment database."""
    manifest = json.loads((FIXTURES / "sources.json").read_text())
    captures = []
    for source in manifest:
        advisory_id = source["id"]
        raw = (archive / f"{advisory_id}.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != source["sha256"]:
            raise ValueError(f"{advisory_id}: archived SHA-256 differs from the matrix")
        normalized = normalize_csaf(raw, source["url"])
        if normalized["advisory_id"] != advisory_id:
            raise ValueError(f"{advisory_id}: advisory identity differs from the matrix")
        products = {rule.get("product") for entry in normalized["entries"] for rule in entry["rules"]}
        captures.append((advisory_id, raw, source["url"], products))
    rows = []
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    with (FIXTURES / "cmdb.csv").open(newline="") as stream:
        for record in csv.DictReader(stream):
            product = INSTALLED_PRODUCT_ALIASES.get(record["product"], record["product"])
            asset = AssetSoftware(record["product"], record["version"], record["platform"] or None,
                                  record["edition"] or None, record["model"] or None)
            for advisory_id, raw, url, products in captures:
                result = evaluate_csaf(raw, url, asset)
                if result.state != "UNKNOWN":
                    if not result.evidence_pointers:
                        raise ValueError(f"{advisory_id}: verdict has no source evidence")
                    bucket = result.state
                elif product not in products:
                    # No canonical product rule was observed in this captured export.
                    bucket = "NO_RECOGNIZED_PRODUCT_SCOPE"
                elif result.reason in INVENTORY_LIMITS:
                    bucket = "INVENTORY_LIMIT"
                else:
                    bucket = "SOURCE_OR_RULE_UNRESOLVED"
                counts[product][bucket] += 1
                rows.append({"hostname": record["hostname"], "product": product,
                             "advisory": advisory_id, "state": result.state, "bucket": bucket,
                             "reason": result.reason, "evidence_pointers": result.evidence_pointers})
    return {"by_product": counts, "pairs": rows}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="directory with the pinned FG-IR-*.json files")
    args = parser.parse_args()
    print(json.dumps(measure(args.archive), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
