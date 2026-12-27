"""Release checks are bounded, local preferences survive restarts, and remote data is untrusted."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from beacon import build_info
from beacon.release_notices import (
    API_URL,
    FRESHNESS,
    INTERVAL,
    MAX_RESPONSE,
    ConfigureNotice,
    DismissNotice,
    ReleaseNoticeError,
    check_once,
    configure,
    dismiss,
    latest_stable,
    newer,
    read,
    release_classification,
    status,
    version_parts,
)


def test_versions_and_explicit_classification(tmp_path, monkeypatch):
    assert newer("0.1.10", "0.1.2")
    assert newer("1.0.0", "0.99.99")
    assert not newer("0.1.2", "0.1.2")
    for value in (None, "v0.1.2", "0.1.2-rc1", "0.1.02", "0.1.2+local", "0.1", "1.2.3\n"):
        assert version_parts(value) is None
    path = tmp_path / "pyproject.toml"
    monkeypatch.setattr(build_info, "PROJECT_MANIFEST", path)
    path.write_text('[tool.beacon.release]\nversion="0.2.0"\nkind="feature"\nsummary=["New feature"]\n')
    assert release_classification("0.2.0") == ("feature", ["New feature"])
    assert release_classification("0.2.1") == ("unclassified", [])
    path.write_text('[tool.beacon.release]\nversion="0.2.0"\nkind="other"\n')
    assert release_classification("0.2.0") == ("unclassified", [])


def test_fetch_contract_and_no_installation_data():
    def respond(request):
        assert str(request.url) == API_URL
        assert request.method == "GET" and not request.url.query
        assert "Authorization" not in request.headers and "Cookie" not in request.headers
        assert request.headers["User-Agent"] == "Beacon-release-check"
        return httpx.Response(200, json={
            "tag_name": "v0.1.10", "draft": False, "prerelease": False,
            "html_url": "https://untrusted.invalid/", "body": "<script>bad</script>",
        })

    with httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=False) as client:
        assert latest_stable(client) == "0.1.10"


@pytest.mark.parametrize("payload", [
    {"tag_name": "v9.0.0", "draft": True, "prerelease": False},
    {"tag_name": "v9.0.0", "draft": False, "prerelease": True},
    {"tag_name": "9.0.0", "draft": False, "prerelease": False},
    {"tag_name": "v1.0.0/evil", "draft": False, "prerelease": False},
    {"tag_name": "v1.0.0-rc", "draft": False, "prerelease": False},
    {"tag_name": "v1.0.0", "draft": False}, [],
])
def test_fetch_rejects_nonstable_or_malformed(payload):
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=payload))) as client:
        with pytest.raises(ReleaseNoticeError):
            latest_stable(client)


@pytest.mark.parametrize("response", [
    httpx.Response(301, headers={"Location": "https://untrusted.invalid/"}),
    httpx.Response(429), httpx.Response(200, content=b"x" * (MAX_RESPONSE + 1)),
    httpx.Response(200, content=b"NOT JSON"),
])
def test_http_failures_and_size_limit(response):
    with httpx.Client(transport=httpx.MockTransport(lambda _: response), follow_redirects=False) as client:
        with pytest.raises((httpx.HTTPError, ValueError)):
            latest_stable(client)


def test_initial_install_upgrade_dismiss_other_account_and_rollback(tmp_path):
    a, b = uuid4(), uuid4()
    now = 100_000
    initial = status(tmp_path, a, "0.1.2", now, host_enabled=False)
    assert initial["installed_notice"] is None and initial["phase"] == "deployment_disabled"
    next_version = status(tmp_path, a, "0.2.0", now, host_enabled=False)
    assert next_version["installed_notice"] == "0.2.0"
    notice = DismissNotice(kind="installed", version="0.2.0")
    assert dismiss(tmp_path, a, "0.2.0", now, notice, host_enabled=False)["installed_notice"] is None
    assert dismiss(tmp_path, a, "0.2.0", now, notice, host_enabled=False)["installed_notice"] is None
    assert status(tmp_path, b, "0.2.0", now, host_enabled=False)["installed_notice"] == "0.2.0"
    assert status(tmp_path, a, "0.1.2", now, host_enabled=False)["installed_notice"] is None
    assert status(tmp_path, a, "0.2.0", now, host_enabled=False)["installed_notice"] is None
    assert status(tmp_path, a, "0.4.0", now, host_enabled=False)["installed_notice"] == "0.4.0"
    assert str(a) not in (tmp_path / "state.json").read_text()
    assert (tmp_path / "state.json").stat().st_mode & 0o777 == 0o600


def test_opt_in_offline_and_bounded_retries_dismiss_persists(tmp_path):
    a, b = uuid4(), uuid4()
    now = 100_000
    calls = []

    def fetch():
        calls.append(True)
        return "0.1.10"

    check_once(tmp_path, "0.1.2", now, host_enabled=True, fetch=fetch)
    assert not calls  # private by default, even with host permission
    configure(tmp_path, a, "0.1.2", now, enabled=True, host_enabled=True)
    check_once(tmp_path, "0.1.2", now, host_enabled=False, fetch=fetch)
    check_once(tmp_path, "0.1.2-rc1", now, host_enabled=True, fetch=fetch)
    assert not calls
    check_once(tmp_path, "0.1.2", now, host_enabled=True, fetch=fetch)
    check_once(tmp_path, "0.1.2", now + 60, host_enabled=True, fetch=fetch)
    assert len(calls) == 1
    assert status(tmp_path, a, "0.1.2", now, host_enabled=True)["available_notice"] == "0.1.10"
    dismissed = dismiss(tmp_path, a, "0.1.2", now, DismissNotice(kind="available", version="0.1.10"),
                        host_enabled=True)
    assert dismissed["available_notice"] is None and dismissed["latest_version"] == "0.1.10"
    assert status(tmp_path, b, "0.1.2", now, host_enabled=True)["available_notice"] == "0.1.10"
    assert status(tmp_path, a, "0.1.2", now, host_enabled=False)["available_notice"] is None
    with pytest.raises(ReleaseNoticeError):
        configure(tmp_path, a, "0.1.2", now, enabled=True, host_enabled=False)
    configure(tmp_path, a, "0.1.2", now, enabled=False, host_enabled=True)
    check_once(tmp_path, "0.1.2", now + INTERVAL, host_enabled=True, fetch=fetch)
    assert len(calls) == 1
    assert status(tmp_path, b, "0.1.2", now, host_enabled=True)["available_notice"] is None
    configure(tmp_path, a, "0.1.2", now, enabled=True, host_enabled=True)
    check_once(tmp_path, "0.1.2", now + INTERVAL, host_enabled=True, fetch=lambda: "0.1.11")
    assert status(tmp_path, a, "0.1.2", now + INTERVAL, host_enabled=True)["available_notice"] == "0.1.11"
    with pytest.raises(ReleaseNoticeError):
        dismiss(tmp_path, a, "0.1.2", now + INTERVAL,
                DismissNotice(kind="available", version="99.9.9"), host_enabled=True)


def test_failure_retains_last_verified_and_throttles_concurrency(tmp_path):
    a = uuid4()
    now = 100_000
    configure(tmp_path, a, "0.1.2", now, enabled=True, host_enabled=True)
    calls: list[int] = []

    def fetch():
        calls.append(1)
        return "0.1.3"

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _: check_once(tmp_path, "0.1.2", now, host_enabled=True, fetch=fetch), range(8)))
    assert calls == [1]

    def fail():
        calls.append(2)
        raise httpx.ReadTimeout("synthetic failure")

    check_once(tmp_path, "0.1.2", now + INTERVAL, host_enabled=True, fetch=fail)
    check_once(tmp_path, "0.1.2", now + INTERVAL + 1, host_enabled=True, fetch=fail)
    assert calls == [1, 2]
    stale = status(tmp_path, a, "0.1.2", now + INTERVAL, host_enabled=True)
    assert stale["phase"] == "stale" and stale["latest_version"] == "0.1.3"
    expired = status(tmp_path, a, "0.1.2", now + FRESHNESS + 1, host_enabled=True)
    assert expired["phase"] == "unavailable" and expired["available_notice"] is None


def test_corrupt_state_fails_closed(tmp_path: Path):
    (tmp_path / "state.json").write_text(json.dumps({"enabled": "true"}))
    with pytest.raises(ReleaseNoticeError):
        read(tmp_path)
    with pytest.raises(ReleaseNoticeError):
        check_once(tmp_path, "0.1.2", 100_000, host_enabled=True, fetch=lambda: pytest.fail("must not fetch"))
    with pytest.raises(ValidationError):
        ConfigureNotice.model_validate({"enabled": "true"})
    with pytest.raises(ValidationError):
        DismissNotice.model_validate({"kind": "available", "version": "0.1.2-rc"})



def test_compose_release_notice_boundary_and_offline_override():
    import yaml

    for root in (Path("."), Path("deploy/compose")):
        compose = yaml.safe_load((root / "compose.yaml").read_text())
        web = compose["services"]["web"]
        assert web["environment"]["BEACON_RUNTIME_RELEASE_NOTICE_DIR"] == "/var/lib/beacon/release-notices"
        volumes = {
            name: [v for v in service.get("volumes", [])
                   if isinstance(v, str) and v.startswith("release_notices:")]
            for name, service in compose["services"].items()
        }
        assert volumes["web"] == ["release_notices:/var/lib/beacon/release-notices"]
        if "backup" in volumes:
            assert volumes["backup"] == ["release_notices:/var/lib/beacon/release-notices:ro"]
        assert not any(v for n, v in volumes.items() if n not in {"web", "backup"})
        assert "release_notices" in compose["volumes"]
        overlay = yaml.safe_load((root / "compose.offline.yaml").read_text())
        assert overlay["services"]["web"]["environment"]["BEACON_RELEASE_CHECK_ENABLED"] == "0"
