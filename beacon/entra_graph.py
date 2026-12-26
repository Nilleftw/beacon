"""Read-only Microsoft Graph proof of current, direct Beacon app-role access.

Only known users requested by Beacon are checked. No directory writes, Graph
mail APIs, token persistence, groups inferred from names, or untrusted URLs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import UUID

import httpx

GRAPH = "https://graph.microsoft.com"
LOGIN = "https://login.microsoftonline.com"
ROLES = frozenset({"Beacon.Operator", "Beacon.Technician", "Beacon.Viewer"})
Proof = Literal["ALLOWED", "DENIED", "UNAVAILABLE"]
MAX_BODY = 2_000_000
MAX_PAGES = 100


@dataclass(frozen=True)
class GraphCredential:
    client_id: UUID
    secret: str = field(repr=False)


def _guid(value: object) -> UUID:
    if not isinstance(value, str):
        raise ValueError
    v = UUID(value)
    if not v.int:
        raise ValueError
    return v


def _json(client: httpx.Client, verb: str, url: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
    with client.stream(verb, url, **kwargs) as response:
        if response.status_code != 200:
            return response.status_code, {}
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > MAX_BODY:
                raise ValueError
        parsed = json.loads(data)
        if not isinstance(parsed, dict):
            raise ValueError
        return response.status_code, parsed


def _success(client: httpx.Client, url: str, **kwargs: Any) -> dict[str, Any]:
    status, data = _json(client, "GET", url, **kwargs)
    if status != 200:
        raise ValueError
    return data


def _next_link(value: object, path: str) -> str:
    if not isinstance(value, str) or len(value) > 8192:
        raise ValueError
    url = urlsplit(value)
    if (url.scheme, url.netloc, url.path) != ("https", "graph.microsoft.com", path) or url.fragment:
        raise ValueError
    return value


def verify_direct_role(client: httpx.Client, credentials: GraphCredential, directory: UUID,
                       application: UUID, person: UUID) -> Proof:
    """Fresh Graph proof; caller must use a pinned TLS client with redirects disabled."""
    if credentials.client_id == application:
        return "UNAVAILABLE"
    try:
        status, token = _json(client, "POST", f"{LOGIN}/{directory}/oauth2/v2.0/token", data={
            "client_id": str(credentials.client_id), "client_secret": credentials.secret,
            "grant_type": "client_credentials", "scope": GRAPH + "/.default",
        })
        access = token.get("access_token")
        if (status != 200 or not isinstance(access, str)
                or not 1 <= len(access) <= 32768 or not access.isascii()):
            return "UNAVAILABLE"
        headers = {"Authorization": f"Bearer {access}"}
        service = _success(client, f"{GRAPH}/v1.0/servicePrincipals(appId='{application}')", headers=headers,
                           params={"$select": "id,appId,appRoles,accountEnabled"})
        if _guid(service["appId"]) != application:
            return "UNAVAILABLE"
        resource = _guid(service["id"])
        if service.get("accountEnabled") is False:
            return "DENIED"
        if service.get("accountEnabled") is not True or not isinstance(service.get("appRoles"), list):
            return "UNAVAILABLE"
        recognized = set()
        for role in service["appRoles"]:
            if not isinstance(role, dict):
                return "UNAVAILABLE"
            if (role.get("isEnabled") is True and role.get("value") in ROLES
                    and isinstance(role.get("allowedMemberTypes"), list)
                    and "User" in role["allowedMemberTypes"]):
                recognized.add(_guid(role["id"]))
        if not recognized:
            return "DENIED"
        # Validate a direct assignment on this resource only. Group-only access
        # does not qualify without a separate, proven membership integration.
        path = f"/v1.0/servicePrincipals/{resource}/appRoleAssignedTo"
        url = GRAPH + path
        params: dict[str, str] | None = {
            "$select": "principalId,principalType,appRoleId,resourceId",
            "$filter": f"principalId eq {person}",
        }
        for _ in range(MAX_PAGES):
            status, assignments = _json(client, "GET", url, headers=headers, params=params)
            # Some tenants reject GUID filters on appRoleAssignedTo; the
            # documented unfiltered resource collection is still narrowly scoped
            # to this Beacon application. Never retain other assignments.
            if status == 400 and params is not None and "$filter" in params:
                status, assignments = _json(client, "GET", url, headers=headers,
                                            params={"$select": params["$select"]})
            if status != 200:
                return "UNAVAILABLE"
            params = None
            rows = assignments.get("value")
            if not isinstance(rows, list):
                return "UNAVAILABLE"
            for row in rows:
                if not isinstance(row, dict) or _guid(row["resourceId"]) != resource:
                    return "UNAVAILABLE"
                if row.get("principalType") == "User" and _guid(row["principalId"]) == person:
                    if row["appRoleId"] in {str(x) for x in recognized}:
                        # Read status last; no mailbox or other profile properties.
                        status, user = _json(client, "GET", f"{GRAPH}/v1.0/users/{person}",
                                             headers=headers, params={"$select": "id,accountEnabled"})
                        if status == 404:
                            return "DENIED"
                        if status != 200 or _guid(user["id"]) != person:
                            return "UNAVAILABLE"
                        enabled = user.get("accountEnabled")
                        if enabled is True:
                            return "ALLOWED"
                        return "DENIED" if enabled is False else "UNAVAILABLE"
            next_link = assignments.get("@odata.nextLink")
            if next_link is None:
                return "DENIED"
            url = _next_link(next_link, path)
        return "UNAVAILABLE"
    except (httpx.HTTPError, ValueError, TypeError, KeyError, RecursionError):
        return "UNAVAILABLE"
