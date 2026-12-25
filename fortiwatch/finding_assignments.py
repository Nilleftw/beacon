"""Assignment is a workflow overlay, not an applicability or access decision."""

from __future__ import annotations

import heapq
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import count
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, RowMapping, and_, func, insert, select, text, tuple_
from sqlalchemy.orm import aliased
from sqlalchemy.sql import ColumnElement

from fortiwatch.auth_config import OidcSettings
from fortiwatch.db import (
    Asset,
    EntraAssignmentProfile,
    Finding,
    FindingAssignmentEvent,
    ManagedLocalAccount,
    MspGrant,
    PrincipalGrant,
    Tenant,
)
from fortiwatch.entra_assignment_profiles import profile_scope, verified_profile_labels
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_auth import LocalAuthSettings
from fortiwatch.workflow_status import COMPLETED_DECISIONS

AssignmentAuth = LocalAuthSettings | OidcSettings | None
Key = tuple[UUID, str, str]
Event = FindingAssignmentEvent
Profile = EntraAssignmentProfile
DirectoryName = tuple[str, str | None]
_HISTORY_LIMIT = 100
_ELIGIBLE_LIMIT = 500


class AssignmentConflict(Exception):
    """The expected assignment revision no longer describes this finding."""


def _identity(event: type[Event], tenant: UUID, key: Key) -> ColumnElement[bool]:
    asset, vendor, advisory = key
    return and_(event.tenant_id == tenant, event.asset_id == asset, event.vendor == vendor,
                event.vendor_advisory_id == advisory)


def _assignee(row: Mapping[str, object] | RowMapping | None, viewer: UUID) -> dict[str, object] | None:
    if row is None or row["assignee_id"] is None:
        return None
    return {"id": row["assignee_id"], "label": row["assignee_label"], "is_me": row["assignee_id"] == viewer}


def assignment_projection(connection: Connection, tenant: UUID, viewer: UUID,
                          rows: Sequence[dict[str, object]]) -> None:
    """Attach retained display labels to the current page with one bounded query."""
    key_columns = Event.asset_id, Event.vendor, Event.vendor_advisory_id
    by_key = {(cast(UUID, row["asset_id"]), cast(str, row["vendor"]),
               cast(str, row["vendor_advisory_id"])): row for row in rows}
    if not by_key:
        return
    for row in rows:
        row["assignee"] = None
    all_keys = list(by_key)
    for start in range(0, len(by_key), 250):
        keys = all_keys[start:start + 250]
        projected = connection.execute(
            select(*key_columns, Event.assignee_id, Event.assignee_label,
                   func.max(Event.created_at).over(partition_by=key_columns).label("last_assignment_at"))
            .where(Event.tenant_id == tenant, tuple_(*key_columns).in_(keys))
            .distinct(*key_columns).order_by(*key_columns, Event.revision.desc())
        ).mappings()
        for item in projected:
            key = item["asset_id"], item["vendor"], item["vendor_advisory_id"]
            result = by_key[key]
            result["assignee"] = _assignee(item, viewer)
            if "last_change_at" in result:
                status_at = cast(datetime | None, result["last_change_at"])
                assigned_at = cast(datetime, item["last_assignment_at"])
                result["last_change_at"] = max(status_at, assigned_at) if status_at else assigned_at


def assigned_to(principal: UUID) -> ColumnElement[bool]:
    later = aliased(Event)
    newer = select(later.revision).where(
        later.tenant_id == Event.tenant_id, later.asset_id == Event.asset_id, later.vendor == Event.vendor,
        later.vendor_advisory_id == Event.vendor_advisory_id, later.revision > Event.revision,
    ).exists()
    return tuple_(Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id).in_(
        select(Event.asset_id, Event.vendor, Event.vendor_advisory_id).where(
            Event.tenant_id == Finding.tenant_id, Event.assignee_id == principal, ~newer,
        ).correlate(Finding)
    )


def _configured(auth: AssignmentAuth) -> LocalAuthSettings | None:
    return auth.emergency if isinstance(auth, OidcSettings) else auth


def _fallback(principal: UUID) -> str:
    return "User " + str(principal)[:8]


def _directory(
    connection: Connection,
    auth: AssignmentAuth,
    tenant: UUID,
    *,
    target: UUID | None = None,
    lock: bool = False,
    caller: TrustedPrincipal | None = None,
    directory: UUID | None = None,
    registration: UUID | None = None,
) -> dict[UUID, DirectoryName]:
    candidates: dict[UUID, DirectoryName] = {}
    local = _configured(auth)
    if local is not None:
        for principal, name in local.configured_identities():
            if local.can_write(principal) and target in (None, principal):
                candidates[principal] = (name, None)
    # Entra profile labels survive logout, but current tenant write access is
    # required on every read/change. The fixed Entra Viewer is never eligible.
    if isinstance(auth, OidcSettings) and auth.viewer_id is None:
        profile_scope(connection, auth.tenant_id)
        permitted = select(PrincipalGrant.principal_id).where(
            PrincipalGrant.tenant_id == tenant, PrincipalGrant.role.in_(("admin", "analyst")),
        ).union(select(MspGrant.principal_id))
        profiles = select(Profile.principal_id, Profile.display_name, Profile.account_handle).where(
            Profile.entra_tenant_id == auth.tenant_id, Profile.principal_id.in_(permitted),
        )
        if target is not None:
            profiles = profiles.where(Profile.principal_id == target)
        for principal, display_name, handle in connection.execute(
            profiles.order_by(Profile.display_name, Profile.account_handle, Profile.principal_id)
            .limit(_ELIGIBLE_LIMIT)
        ):
            label = display_name or handle or _fallback(principal)
            candidates.setdefault(principal, (label, handle if handle and handle != label else None))
    elif not isinstance(auth, OidcSettings):
        from sqlalchemy import or_

        from fortiwatch.db import ManagedLocalRole
        delegated = select(ManagedLocalRole.id).where(
            ManagedLocalRole.permissions.contains(["advisories_write"])
        )
        query = select(ManagedLocalAccount.principal_id, ManagedLocalAccount.username).where(
            ManagedLocalAccount.blocked_at.is_(None), ManagedLocalAccount.removed_at.is_(None),
            ManagedLocalAccount.temporary_until.is_(None),
            or_(ManagedLocalAccount.roles.overlap(["operator", "technician"]),
                ManagedLocalAccount.roles.overlap(select(func.array_agg(delegated.subquery().c.id)).scalar_subquery())),
        )
        if target is not None:
            query = query.where(ManagedLocalAccount.principal_id == target)
        if lock:
            query = query.with_for_update(read=True)
        for row in connection.execute(query.order_by(ManagedLocalAccount.username).limit(_ELIGIBLE_LIMIT)):
            candidates.setdefault(row.principal_id, (row.username, None))
    if auth is None:
        grants = select(PrincipalGrant.principal_id).where(
            PrincipalGrant.tenant_id == tenant, PrincipalGrant.role.in_(("admin", "analyst")),
            ~select(ManagedLocalAccount.principal_id).where(
                ManagedLocalAccount.principal_id == PrincipalGrant.principal_id,
            ).exists(),
        ).order_by(PrincipalGrant.principal_id)
        if target is not None:
            grants = grants.where(PrincipalGrant.principal_id == target)
        for principal in connection.scalars(grants.limit(_ELIGIBLE_LIMIT)):
            candidates.setdefault(principal, (_fallback(principal), None))
    eligible = {}
    for principal, label in candidates.items():
        try:
            role = authorize(connection, TrustedPrincipal(principal), tenant).role
        except PermissionError:
            continue
        from fortiwatch.feature_permissions import account_features
        delegated_access = account_features(connection, principal)
        if role in {"admin", "analyst"} or (
            delegated_access and "advisories_write" in delegated_access.permissions
        ):
            eligible[principal] = label
    # Known verified Microsoft colleagues can receive workflow assignments without
    # a running session. This cached role only controls assignment eligibility;
    # every actual read/write still requires the assignee's current authorization.
    if directory and registration:
        rows = connection.execute(text(
            "SELECT * FROM public.known_entra_assignment_targets(:directory,:registration)"
        ), {"directory": directory, "registration": registration})
        for person, display, handle in rows:
            if target not in (None, person) or (local and local.username_for(person)):
                continue
            label = display or handle or _fallback(person)
            eligible.setdefault(person, (label, handle if handle and handle != label else None))
    # The current caller's verified session can additionally prove eligibility.
    if caller and caller.entra_session_hash and directory and target in (None, caller.id):
        if authorize(connection, caller, tenant).role in {"admin", "analyst"}:
            label = verified_profile_labels(connection, directory, {caller.id}).get(caller.id)
            if label:
                eligible[caller.id] = (label, None)
    return eligible


def _actor_label(
    connection: Connection, auth: AssignmentAuth, principal: UUID, directory: UUID | None = None
) -> str:
    local = _configured(auth)
    if local and (label := local.username_for(principal)):
        return label
    if isinstance(auth, OidcSettings):
        profile_scope(connection, auth.tenant_id)
        row = connection.execute(select(Profile.display_name, Profile.account_handle).where(
            Profile.principal_id == principal, Profile.entra_tenant_id == auth.tenant_id,
        )).one_or_none()
        if row:
            return row.display_name or row.account_handle or _fallback(principal)
    local_name = connection.scalar(select(ManagedLocalAccount.username).where(
        ManagedLocalAccount.principal_id == principal,
    ))
    if local_name:
        return local_name
    if directory:
        label = verified_profile_labels(connection, directory, {principal}).get(principal)
        if label:
            return label
    return _fallback(principal)


def _finding(connection: Connection, tenant: UUID, key: Key, *, write: bool) -> bool:
    from fortiwatch.findings import _outside_current_product_scope

    asset, vendor, advisory = key
    if write:
        # Match the inventory/workflow lock order; the asset lock also serializes
        # first claims, when there is no assignment event available to lock yet.
        if connection.scalar(select(Asset.id).where(
            Asset.tenant_id == tenant, Asset.id == asset,
        ).with_for_update()) is None:
            raise LookupError("finding not found")
    row = connection.execute(select(Asset.retired_at, Tenant.retired_at).select_from(Asset).join(
        Finding, (Finding.tenant_id == Asset.tenant_id) & (Finding.asset_id == Asset.id),
    ).join(Tenant, Tenant.id == Asset.tenant_id).where(
        Finding.tenant_id == tenant, Finding.asset_id == asset, Finding.vendor == vendor,
        Finding.vendor_advisory_id == advisory, ~_outside_current_product_scope(),
    )).one_or_none()
    if row is None:
        raise LookupError("finding not found")
    return all(retired is None for retired in row)


def _events(connection: Connection, tenant: UUID, key: Key) -> Sequence[RowMapping]:
    return connection.execute(select(
        Event.id, Event.revision, Event.actor_label, Event.previous_label, Event.assignee_id,
        Event.assignee_label, Event.created_at,
    ).where(_identity(Event, tenant, key)).order_by(Event.revision.desc())
        .limit(_HISTORY_LIMIT + 1)).mappings().all()


def _detail(connection: Connection, auth: AssignmentAuth, tenant: UUID, caller: TrustedPrincipal,
            key: Key, *, can_assign: bool, directory: UUID | None = None,
            registration: UUID | None = None) -> dict[str, object]:
    principal = caller.id
    events = _events(connection, tenant, key)
    latest = events[0] if events else None
    eligible = (_directory(connection, auth, tenant, caller=caller, directory=directory,
                           registration=registration) if can_assign else {})
    return {
        "viewer_id": principal, "assignee": _assignee(latest, principal),
        "revision": latest["revision"] if latest else 0,
        "can_assign": can_assign,
        "eligible": [
            {"id": user_id, "label": label, **({"secondary": handle} if handle else {})}
            for user_id, (label, handle) in sorted(
                eligible.items(), key=lambda item: (item[1][0].casefold(), item[1][1] or "", item[0]),
            )
        ],
        "history": [{"id": event["id"], "actor_label": event["actor_label"],
                     "previous_label": event["previous_label"], "next_label": event["assignee_label"],
                     "created_at": event["created_at"]} for event in events[:_HISTORY_LIMIT]],
        "history_has_more": len(events) > _HISTORY_LIMIT,
    }


def assignment_details(engine: Engine, auth: AssignmentAuth, principal: TrustedPrincipal,
                       tenant: UUID, key: Key, *, directory: UUID | None = None,
                       registration: UUID | None = None) -> dict[str, object]:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant)
        active = _finding(connection, tenant, key, write=False)
        local = _configured(auth)
        # A configured read-only local observer is never writable, even if a
        # mistakenly provisioned database grant would otherwise look writable.
        local_readonly = bool(
            local and local.username_for(principal.id) and not local.can_write(principal.id)
        )
        return _detail(connection, auth, tenant, principal, key, directory=directory,
                       registration=registration, can_assign=active and (scope.role in {"admin", "analyst"}
                                              or "advisories_write" in (principal.feature_permissions or ()))
                       and not local_readonly)


@dataclass(frozen=True)
class AssignmentTarget:
    asset_id: UUID
    expected_assignee_id: UUID | None
    expected_revision: int


MAX_ASSIGNMENT_BATCH_SIZE = 25


def _change_assignment(connection: Connection, auth: AssignmentAuth, principal: TrustedPrincipal,
                       tenant: UUID, key: Key, assignee: UUID | None, expected: UUID | None,
                       expected_revision: int, directory: UUID | None,
                       registration: UUID | None) -> dict[str, object]:
    if not _finding(connection, tenant, key, write=True):
        raise AssignmentConflict("finding is no longer active")
    events = _events(connection, tenant, key)
    latest = events[0] if events else None
    revision, previous, prior_label = (
        (latest["revision"], latest["assignee_id"], latest["assignee_label"])
        if latest else (0, None, None)
    )
    if revision != expected_revision or previous != expected:
        raise AssignmentConflict("assignment changed")
    if assignee != previous:
        label = None
        if assignee is not None:
            name = _directory(connection, auth, tenant, target=assignee, lock=True,
                              caller=principal, directory=directory, registration=registration).get(assignee)
            if name is None:
                raise ValueError("assignee is not eligible")
            label = name[0]
        asset, vendor, advisory = key
        event_id = uuid4()
        connection.execute(insert(Event).values(
            tenant_id=tenant, asset_id=asset, vendor=vendor, vendor_advisory_id=advisory,
            revision=revision + 1, id=event_id, actor_id=principal.id,
            actor_label=_actor_label(connection, auth, principal.id, directory),
            previous_assignee_id=previous, previous_label=prior_label,
            assignee_id=assignee, assignee_label=label,
        ))
        # Local and Microsoft identities have separate inboxes even for coincident UUIDs.
        local = _configured(auth)
        is_local = bool(assignee and (
            (local and local.username_for(assignee)) or connection.scalar(
                select(ManagedLocalAccount.principal_id).where(ManagedLocalAccount.principal_id == assignee))
        ))
        entra_directory = auth.tenant_id if isinstance(auth, OidcSettings) else directory
        notice_directory = entra_directory if entra_directory and not is_local else UUID(int=0)
        notice_registration = registration if registration and notice_directory.int else notice_directory
        connection.execute(
            text("SELECT public.record_assignment_notice(:tenant,:event,:directory,:registration)"),
                           {"tenant": tenant, "event": event_id, "directory": notice_directory,
                            "registration": notice_registration})
    return _detail(connection, auth, tenant, principal, key, can_assign=True, directory=directory,
                   registration=registration)


def _authorize_change(connection: Connection, auth: AssignmentAuth,
                      principal: TrustedPrincipal, tenant: UUID) -> None:
    authorize(connection, principal, tenant, write=True)
    local = _configured(auth)
    if local and local.username_for(principal.id) and not local.can_write(principal.id):
        raise PermissionError("principal has no required tenant grant")


def change_assignment(engine: Engine, auth: AssignmentAuth, principal: TrustedPrincipal,
                      tenant: UUID, key: Key, assignee: UUID | None, expected: UUID | None,
                      expected_revision: int, *, directory: UUID | None = None,
                      registration: UUID | None = None) -> dict[str, object]:
    with engine.begin() as connection:
        _authorize_change(connection, auth, principal, tenant)
        return _change_assignment(connection, auth, principal, tenant, key, assignee, expected,
                                  expected_revision, directory, registration)


def change_assignment_batch(engine: Engine, auth: AssignmentAuth, principal: TrustedPrincipal,
                            tenant: UUID, vendor: str, advisory: str, assignee: UUID,
                            targets: Sequence[AssignmentTarget], *,
                            directory: UUID | None = None,
                            registration: UUID | None = None) -> list[dict[str, object]]:
    if not 1 <= len(targets) <= MAX_ASSIGNMENT_BATCH_SIZE:
        raise ValueError("invalid batch size")
    if len({item.asset_id for item in targets}) != len(targets):
        raise ValueError("duplicate batch asset")
    with engine.begin() as connection:
        _authorize_change(connection, auth, principal, tenant)
        # One workspace and advisory, ordered asset locks. Any conflict rolls the
        # whole transaction back, including every individual history event.
        results = {}
        for item in sorted(targets, key=lambda item: item.asset_id):
            results[item.asset_id] = _change_assignment(
                connection, auth, principal, tenant, (item.asset_id, vendor, advisory),
                assignee, item.expected_assignee_id, item.expected_revision, directory, registration,
            )
        return [{"asset_id": item.asset_id, **results[item.asset_id]} for item in targets]


def _work_order(row: dict[str, object]) -> tuple[bool, bool, int, float, str, str, str, str]:
    ranks = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    scores = cast(list[dict[str, str]], row.get("matched_cvss_scores") or [])
    severity = max((ranks.get((score.get("severity") or "").upper(), 0) for score in scores), default=0)
    return (not bool(row.get("matched_kev")), row["match_state"] != "AFFECTED", -severity,
            cast(datetime, row["evaluated_at"]).timestamp(), str(row["tenant_id"]), str(row["asset_id"]),
            str(row["vendor"]), str(row["vendor_advisory_id"]))


def my_work(engine: Engine, principal: TrustedPrincipal, limit: int, offset: int, *,
            fixed_workspace: UUID | None = None, servers: bool = False) -> dict[str, object]:
    from fortiwatch.findings import list_findings
    from fortiwatch.msp_overview import msp_workspaces

    # Page by workspaces and DB-filter to this viewer's current assignments before
    # enrichment. Keep bounded memory while counting the whole open queue.
    def workspaces() -> Iterator[UUID]:
        if fixed_workspace is not None:
            yield fixed_workspace
            return
        for start in range(0, 10001, 100):
            page = msp_workspaces(engine, principal, 100, start)
            for item in cast(list[dict[str, object]], page["items"]):
                yield cast(UUID, item["id"])
            if not page["has_more"]:
                break

    def open_rows() -> Iterator[dict[str, object]]:
        for tenant in workspaces():
            for begin in count(0, 100):
                rows = list_findings(
                    engine, principal, tenant, 100, begin, assignee_id=principal.id, servers=servers,
                )
                for row in rows:
                    assignee = cast(dict[str, object] | None, row["assignee"])
                    if assignee is None or assignee["is_me"] is not True:
                        continue
                    if row["match_state"] == "NOT_AFFECTED" and not row["evaluation_stale"]:
                        continue
                    if row["workflow_state"] in COMPLETED_DECISIONS:
                        continue
                    yield row
                if len(rows) < 100:
                    break

    total = review = 0

    def counted() -> Iterator[dict[str, object]]:
        nonlocal total, review
        for row in open_rows():
            needs_review = (row["match_state"] == "UNKNOWN" or row["evaluation_stale"]
                            or row["workflow_state"] in ("RECHECK_PENDING", "NEEDS_REVIEW"))
            row["needs_review"] = bool(needs_review)
            total += 1
            review += bool(needs_review)
            yield row

    page = heapq.nsmallest(offset + limit, counted(), key=_work_order)
    fields = (
        "tenant_id",
        "asset_id",
        "vendor",
        "vendor_advisory_id",
        "hostname",
        "advisory_title",
        "match_state",
        "workflow_state",
        "assignee",
        "evaluation_stale",
        "needs_review",
        "last_change_at",
    )
    return {"total": total, "needs_review": review, "has_more": total > offset + limit,
            "items": [{field: row.get(field) for field in fields} for row in page[offset:]]}
