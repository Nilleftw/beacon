from uuid import uuid4

import httpx
import pytest

from fortiwatch.entra_graph import GraphCredential, verify_direct_role


@pytest.mark.parametrize("mode,expected", [
    ("valid", "ALLOWED"), ("disabled", "DENIED"), ("deleted", "DENIED"),
    ("no-role", "DENIED"), ("group-only", "DENIED"), ("role-disabled", "DENIED"),
    ("paged", "ALLOWED"), ("malicious-page", "UNAVAILABLE"), ("bad-resource", "UNAVAILABLE"),
    ("throttled", "UNAVAILABLE"), ("forbidden", "UNAVAILABLE"), ("wrong-user", "UNAVAILABLE"),
    ("filter-unsupported", "ALLOWED"), ("filter-unsupported-denied", "DENIED"),
])
def test_graph_current_direct_assignment(mode, expected):
    directory, app, client_id, person, resource, role = (uuid4() for _ in range(6))
    credential = GraphCredential(client_id, "synthetic-only-secret")
    seen = []

    def reply(request):
        seen.append((request.method, request.url.host, request.url.path))
        if request.method == "POST":
            assert request.url.host == "login.microsoftonline.com"
            assert str(directory) in request.url.path
            return httpx.Response(200, json={"access_token": "synthetic-token"})
        assert request.method == "GET" and request.url.host == "graph.microsoft.com"
        assert request.headers["Authorization"] == "Bearer synthetic-token"
        if "(appId=" in request.url.path:
            assert str(app) in request.url.path
            return httpx.Response(200, json={"id": str(resource), "appId": str(app), "accountEnabled": True,
                                           "appRoles": [{"id": str(role), "value": "Beacon.Technician",
                                               "isEnabled": mode != "role-disabled",
                                               "allowedMemberTypes": ["User"]}]})
        if request.url.path.endswith("appRoleAssignedTo"):
            if mode == "throttled":
                return httpx.Response(429)
            if mode == "forbidden":
                return httpx.Response(403)
            assert str(resource) in request.url.path
            if mode.startswith("filter-unsupported"):
                if "$filter" in request.url.params:
                    return httpx.Response(400)
                assert request.url.params["$select"] == "principalId,principalType,appRoleId,resourceId"
            elif "$skiptoken" not in request.url.params:
                assert request.url.params["$filter"] == f"principalId eq {person}"
            if mode in {"paged", "malicious-page"} and "$skiptoken" not in request.url.params:
                url = f"https://graph.microsoft.com{request.url.path}?$skiptoken=next"
                if mode == "malicious-page":
                    url = "https://example.invalid/steal"
                return httpx.Response(200, json={"value": [], "@odata.nextLink": url})
            return httpx.Response(200, json={"value": [{"resourceId": str(uuid4() if mode == "bad-resource"
                                            else resource),
                                            "principalType": "Group" if mode == "group-only" else "User",
                                            "principalId": str(uuid4() if mode ==
                                                               "filter-unsupported-denied" else person),
                                            "appRoleId": str(uuid4() if mode == "no-role"
                                                                                       else role)}]})
        assert request.url.path == f"/v1.0/users/{person}"
        assert request.url.params["$select"] == "id,accountEnabled"
        if mode == "deleted":
            return httpx.Response(404)
        return httpx.Response(200, json={"id": str(uuid4() if mode == "wrong-user" else person),
                                        "accountEnabled": mode != "disabled"})

    with httpx.Client(transport=httpx.MockTransport(reply), follow_redirects=False,
                      trust_env=False) as client:
        assert verify_direct_role(client, credential, directory, app, person) == expected
    assert all(host in {"login.microsoftonline.com", "graph.microsoft.com"} for _, host, _ in seen)
    assert "synthetic-only-secret" not in repr(credential)
