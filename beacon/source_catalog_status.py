"""Read the same verified catalog artifacts used by Inventory, without starting workers."""

import time
from typing import Any

from beacon.fortios_releases import releases
from beacon.fortios_sync import configured_directory, read, selection_opted_out, status
from beacon.product_releases import PRODUCTS, directories, read_catalog
from beacon.vendor_products import NATIVE_CATALOG_PRODUCTS, ProductPolicy


def native_catalogs(vendor: str, selection: ProductPolicy, *, enabled: bool,
                    available: bool) -> list[dict[str, Any]]:
    if vendor == "microsoft":
        return []
    root = configured_directory()
    paths = directories()
    entries = [(key, product.name, paths.get(key)) for key, product in PRODUCTS.items()
               if product.vendor.lower() == vendor]
    if vendor == "fortinet":
        entries.insert(0, ("fortios", "FortiOS", root))
    items = []
    for key, name, directory in entries:
        try:
            rows = releases() if key == "fortios" else read_catalog(directory) if directory else []
            raw_state = read(directory) if directory else {}
            state = status(raw_state, time.time()) if directory else {"phase": "not_configured"}
        except (OSError, ValueError):
            rows, state, raw_state = [], {"phase": "unavailable"}, {}
        selected = selection.catalog_includes(vendor, NATIVE_CATALOG_PRODUCTS[key])
        phase = (
            "paused" if not enabled else "unavailable" if not available else
            "excluded" if not selected else
            "queued" if selection.generation > (raw_state.get("product_generation") or 0)
            and not selection_opted_out(raw_state) and directory
            else str(state.get("phase", "unavailable"))
        )
        items.append({"id": key, "name": name, "phase": phase, "selected": selected,
                      "last_result": state.get("last_result"),
                      "last_success_at": state.get("last_success_at"),
                      "release_count": len(rows),
                      "model_count": len({model for row in rows for model in row["models"]})})
    return items
