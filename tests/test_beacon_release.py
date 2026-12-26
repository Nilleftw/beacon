"""Offline checks for public settings and the retained credential format."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from podman_compose import var_interpolate

from tools.bootstrap_cutover_host import HostCutoverUnavailable, _edit_env, _env


@pytest.mark.parametrize("directory", [Path("."), Path("deploy/compose")])
def test_installation_aliases(directory):
    config = yaml.safe_load((directory / "compose.yaml").read_text())
    assert config["name"] == "beacon"
    web = config["services"]["web"]["environment"]
    for key, old, new in [
        ("BEACON_RUNTIME_BIND_ADDRESS", "192.168.1.1", "127.0.0.1"),
        ("BEACON_LOCAL_SESSION_MINUTES", "120", "60"),
        ("BEACON_ADVISORY_HISTORY_YEARS", "2", "1"),
    ]:
        alias = key.replace("BEACON_RUNTIME_", "BEACON_", 1)
        assert var_interpolate(web[key], {key: old}) == old
        assert var_interpolate(web[key], {key: old, alias: new}) == new
    assert var_interpolate(web["BEACON_LOCAL_SESSION_MINUTES"], {}) == "480"
    if directory == Path("."):
        assert (
            var_interpolate(web["BEACON_RUNTIME_OPERATOR_HASH"], {"BEACON_OPERATOR_HASH": "fixture"})
            == "fixture"
        )
    else:
        assert config["x-app"]["image"] == "ghcr.io/nilleftw/beacon-app:stable-v2"



def test_published_package_matches_installation_and_documentation(tmp_path):
    workflow = yaml.safe_load(Path(".github/workflows/publish-image.yml").read_text())
    job = workflow["jobs"]["publish"]
    revision = next(step for step in job["steps"] if step.get("id") == "revision")
    package_line = next(line for line in revision["run"].splitlines() if 'echo "PACKAGE=' in line)
    output = tmp_path / "github_env"
    subprocess.run(
        ["bash", "-c", package_line],
        env={"PATH": os.environ["PATH"], "GITHUB_REPOSITORY": "Nilleftw/beacon", "GITHUB_ENV": str(output)},
        check=True,
    )
    package = output.read_text().strip().removeprefix("PACKAGE=")
    assert package == "nilleftw/beacon-app"
    expected = "ghcr.io/" + package + ":stable-v2"
    assert yaml.safe_load(Path("deploy/compose/compose.yaml").read_text())["x-app"]["image"] == expected
    assert expected in Path("README.md").read_text()
    assert "ghcr.io/" + package in Path("docs/RELEASING.md").read_text()
    assert "github.repository == vars.BEACON_PUBLISH_REPOSITORY" in job["if"]
    assert "github.event.repository.fork == false" in job["if"]


def test_source_credentials_with_actual_docker_compose(tmp_path):
    binary = os.environ.get("BEACON_TEST_DOCKER_COMPOSE")
    command = [binary] if binary else ["docker", "compose"]
    if not shutil.which(command[0]):
        pytest.skip("Docker Compose is not available")
    if subprocess.run(command + ["version"], capture_output=True).returncode:
        pytest.skip("Docker Compose is not available")
    keys = (
        "OWNER_DB_PASSWORD", "APP_DB_PASSWORD", "SOURCE_DB_PASSWORD", "TENANT_ID",
        "OPERATOR_ID", "EVALUATOR_ID", "OPERATOR_HASH", "SESSION_KEY",
    )
    configs = []
    env = {k: v for k, v in os.environ.items() if not k.startswith("BEACON_")}
    for prefix in ("BEACON_", "BEACON_RUNTIME_"):
        env_file = tmp_path / (prefix + "only.env")
        env_file.write_text("".join(f"{prefix}{key}=synthetic-{key.lower()}\n" for key in keys))
        result = subprocess.run(
            command + ["--env-file", str(env_file), "-f", "compose.yaml", "-f",
                       "compose.offline.yaml", "config", "--format", "json"],
            env=env, capture_output=True, check=True, text=True,
        )
        configs.append(json.loads(result.stdout))
    assert configs[0] == configs[1]
    services = configs[0]["services"]
    assert services["db"]["environment"]["POSTGRES_PASSWORD"] == "synthetic-owner_db_password"
    assert services["setup"]["environment"]["BEACON_RUNTIME_APP_DB_PASSWORD"] == "synthetic-app_db_password"
    assert services["web"]["environment"]["BEACON_RUNTIME_OPERATOR_HASH"] == "synthetic-operator_hash"


def test_cutover_edits_in_place_and_rejects_duplicate_spellings():
    key = "BEACON_RUNTIME_OPERATOR_HASH"
    original = "BEACON_OPERATOR_HASH='fixture'\n"
    assert _env(original, {key}) == {key: "fixture"}
    assert _edit_env(original, {key: "changed"}) == "BEACON_OPERATOR_HASH='changed'\n"
    with pytest.raises(HostCutoverUnavailable):
        _edit_env(original + "BEACON_RUNTIME_OPERATOR_HASH=other\n", {key: "changed"})


def test_process_aliases_and_child_override():
    env = {
        "PATH": os.environ["PATH"], "BEACON_BIND_ADDRESS": "127.0.0.1",
        "BEACON_RUNTIME_BIND_ADDRESS": "192.168.1.1", "BEACON_DATABASE_URL": "fixture",
        "BEACON_SMTP_HOST": "relay.invalid", "BEACON_UNRELATED": "untouched",
    }
    subprocess.run([sys.executable, "-c", """
import os, subprocess, sys
from tools.compose_service import bind_address
assert str(bind_address()) == '127.0.0.1'
assert os.environ['BEACON_DATABASE_URL'] == 'fixture'
assert os.environ['BEACON_RUNTIME_SMTP_HOST'] == os.environ['BEACON_SMTP_HOST'] == 'relay.invalid'
assert os.environ['BEACON_UNRELATED'] == 'untouched'
os.environ['BEACON_DATABASE_URL'] = 'child'
subprocess.run([sys.executable, '-c',
    "import os, beacon; assert os.environ['BEACON_DATABASE_URL'] == 'child'"], check=True)
"""], env=env, check=True)


def test_initial_password_alias_and_host_admin_boundary():
    services = yaml.safe_load(Path("deploy/compose/compose.yaml").read_text())["services"]
    setup = services["initialize"]["environment"]
    password = setup["BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD"]
    old = {"BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD": "legacy-fixture-only"}
    assert var_interpolate(password, old) == old["BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD"]
    assert var_interpolate(password, old | {"BEACON_INITIAL_OPERATOR_PASSWORD": ""}) == ""
    assert var_interpolate(password, old | {"BEACON_INITIAL_OPERATOR_PASSWORD": "new"}) == "new"
    for service in ("initialize", "web"):
        flag = services[service]["environment"]["BEACON_RUNTIME_BOOTSTRAP_DATABASE_CREDENTIAL"]
        assert var_interpolate(flag, {"BEACON_BOOTSTRAP_DATABASE_CREDENTIAL": "1"}) == "1"
    host = services["initial-password"]
    assert host["profiles"] == ["host-admin"] and host["logging"] == {"driver": "none"}
    assert host["networks"] == ["database"] and host["volumes"] == ["bootstrap_config:/bootstrap:ro"]
    assert "environment" not in host and "ports" not in host
    for service in services.values():
        assert not {"BEACON_CHANGE_KEY", "BEACON_INITIAL_KEY", "BEACON_SEED_HASH"}.intersection(
            service.get("environment", {})
        )
