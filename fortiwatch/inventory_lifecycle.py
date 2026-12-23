"""Lifecycle rules shared by inventory management and destructive-action guards."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

InventoryAction = Literal["edit", "retire", "restore", "delete"]


@dataclass(frozen=True)
class InventoryState:
    retired: bool
    has_active_children: bool = False
    has_references: bool = False


def inventory_action_error(
    action: InventoryAction, state: InventoryState, *, role: str,
) -> str | None:
    """Return a stable denial code; callers must evaluate under their write lock."""
    if role not in {"analyst", "admin"} or (action == "delete" and role != "admin"):
        return "FORBIDDEN"
    if action == "edit":
        return "OBJECT_RETIRED" if state.retired else None
    if action == "retire":
        if state.retired:
            return "OBJECT_RETIRED"
        return "ACTIVE_DEPENDENCIES" if state.has_active_children else None
    if not state.retired:
        return "OBJECT_ACTIVE"
    if action == "delete" and state.has_references:
        return "HISTORY_OR_DEPENDENCIES"
    return None
