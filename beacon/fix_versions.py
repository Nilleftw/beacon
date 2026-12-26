"""Shared policy for comparing releases already scoped by a vendor adapter."""
from __future__ import annotations

VERIFIED_RELEASE_FIX = "vendor-confirmed fix covers this release in the same branch"


def meets_fix_floor(
    installed: tuple[int, ...], minimum: tuple[int, ...], *, train_components: int = 2,
) -> bool:
    """Never infer order across trains or version formats."""
    return (
        len(installed) == len(minimum)
        and 0 < train_components < len(installed)
        and installed[:train_components] == minimum[:train_components]
        and installed >= minimum
    )
