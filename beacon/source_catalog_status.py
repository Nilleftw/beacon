"""Read the same verified catalog artifacts used by Inventory, without starting workers."""

import time
from typing import Any

from beacon.fortios_releases import releases
from beacon.fortios_sync import catalog_status, configured_directory, read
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
        selected = selection.catalog_includes(vendor, NATIVE_CATALOG_PRODUCTS[key])
        try:
            rows = releases() if key == "fortios" else read_catalog(directory) if directory else []
            state = catalog_status(read(directory), time.time(), selection.generation,
                                   paused=not enabled, excluded=not selected, available=available,
                                   configured=directory is not None)
        except (OSError, ValueError):
            rows = []
            state = catalog_status({}, time.time(), selection.generation,
                                   paused=not enabled, excluded=not selected, available=available,
                                   configured=directory is not None)
        phase = str(state["phase"])
        items.append({"id": key, "name": name, "phase": phase, "selected": selected,
                      "last_result": state.get("last_result"),
                      "last_success_at": state.get("last_success_at"),
                      "release_count": len(rows),
                      "model_count": len({model for row in rows for model in row["models"]})})
    return items
