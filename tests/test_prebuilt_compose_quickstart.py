"""Contract checks for the quickstart layout and first-run/upgrade projections."""

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

QUICKSTART = Path("deploy/compose")
OPTIONAL_DB_KEYS = (
    "BEACON_RUNTIME_SMTP_DB_PASSWORD",
    "BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD",
    "BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD",
)


def test_quickstart_worker_network_and_secret_boundaries():
    cfg = yaml.safe_load((QUICKSTART / "compose.yaml").read_text())
    services = cfg["services"]
    offline = yaml.safe_load((QUICKSTART / "compose.offline.yaml").read_text())["services"]

    assert cfg["name"] == "beacon"
    assert services["db"]["volumes"][0] == "pgdata:/var/lib/postgresql/data"
    assert "ports" not in services["db"] and cfg["networks"]["database"]["internal"]
    assert services["initialize"]["network_mode"] == "none"
    assert services["initialize"]["cap_add"] == ["CHOWN"]
    assert services["recovery-cleanup"]["networks"] == ["database"]
    assert (services["recovery-mail"]["environment"]["BEACON_RUNTIME_SMTP_SETTINGS_DIR"]
            == services["smtp"]["environment"]["BEACON_RUNTIME_SMTP_SETTINGS_DIR"])
    assert "smtp_settings:/var/lib/beacon/smtp-settings:ro" in services["recovery-mail"]["volumes"]
    assert "profiles" not in services["smtp"]
    assert "profiles" not in services["recovery-mail"]
    assert offline["recovery-mail"]["profiles"] == ["recovery"]
    assert (services["web"]["environment"]["BEACON_RUNTIME_KEV_SYNC_DIR"]
            == services["kev"]["environment"]["BEACON_RUNTIME_KEV_SYNC_DIR"])
    assert offline["web"]["environment"]["BEACON_RUNTIME_KEV_SYNC_DIR"] == ""
    assert offline["web"]["environment"]["BEACON_RUNTIME_FORTINET_HISTORY_ENABLED"] == "0"
    assert offline["fortinet-history"]["profiles"] == ["enable-public-advisories"]
    assert services["fortinet-history"]["command"] == ["fortinet-history"]

    mounts = {
        "smtp_config": ("smtp", "/run/beacon/smtp-config"),
        "recovery_mail_config": ("recovery-mail", "/run/beacon/recovery-config"),
        "recovery_cleanup_config": ("recovery-cleanup", "/run/beacon/recovery-config"),
    }
    for volume, (consumer, path) in mounts.items():
        assert f"{volume}:{path}:ro" in services[consumer]["volumes"]
        assert [
            name for name, service in services.items()
            if any(isinstance(v, str) and v.startswith(volume + ":") for v in service.get("volumes", []))
        ] == ["initialize", consumer]


@pytest.mark.parametrize(
    ("requested", "expected"),
    [("", None), ("none", frozenset()), ("juniper", frozenset({"juniper"})),
     ("fortinet,juniper", frozenset({"fortinet", "juniper"}))],
)
def test_quickstart_passes_initial_vendor_selection_to_database_setup(
    requested, expected, monkeypatch, tmp_path,
):
    from beacon.vendor_modules import archive_configured, initial_selection

    config = yaml.safe_load((QUICKSTART / "compose.yaml").read_text())
    services = config["services"]
    setup = services["setup"]
    env = setup["environment"]
    # Compose interpolates the requested setting on the one-shot database setup,
    # not the unrelated, networkless credential initializer.
    assert env["BEACON_INITIAL_VENDOR_MODULES"] == "${BEACON_INITIAL_VENDOR_MODULES:-}"
    assert env["BEACON_VENDOR_MODULES_ARCHIVE"] == "1"
    source_setup_env = yaml.safe_load(Path("compose.yaml").read_text())["services"]["setup"]["environment"]
    for key in ("BEACON_INITIAL_VENDOR_MODULES", "BEACON_VENDOR_MODULES_ARCHIVE"):
        assert env[key] == source_setup_env[key]
    for name, service in services.items():
        if name != "setup":
            assert "BEACON_INITIAL_VENDOR_MODULES" not in service.get("environment", {})
    assert setup["depends_on"]["db"]["condition"] == "service_healthy"
    for name in ("fortinet", "cisco", "msrc", "cvelist", "vendor-catalog"):
        assert services[name]["depends_on"]["setup"]["condition"] == "service_completed_successfully"

    # Exercise the actual prebuilt entrypoint that merges the service environment
    # with the initializer's credential projection and execs database setup.
    monkeypatch.setenv("BEACON_INITIAL_VENDOR_MODULES", requested)
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", env["BEACON_VENDOR_MODULES_ARCHIVE"])
    projection = tmp_path / "service.json"
    projection.write_text(json.dumps({"BEACON_RUNTIME_TENANT_ID": "synthetic-tenant"}))
    source = setup["entrypoint"][-1].replace("/run/beacon/config/service.json", str(projection))

    captured = {}

    def capture_exec(executable, argv, environ):
        assert argv[1:] == ["-m", "tools.compose_service", "setup"]
        assert environ["BEACON_RUNTIME_TENANT_ID"] == "synthetic-tenant"
        assert environ["BEACON_INITIAL_VENDOR_MODULES"] == requested
        assert environ["BEACON_VENDOR_MODULES_ARCHIVE"] == "1"
        captured.update(environ)

    monkeypatch.setattr(os, "execve", capture_exec)
    monkeypatch.setattr("sys.argv", ["-c", *setup["command"]])
    exec(compile(source, "quickstart-setup", "exec"), {})
    assert captured
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", captured["BEACON_VENDOR_MODULES_ARCHIVE"])
    assert archive_configured()
    selected = initial_selection(captured["BEACON_INITIAL_VENDOR_MODULES"], archive=archive_configured())
    assert selected == expected


@pytest.fixture
def initializer(monkeypatch, tmp_path):
    cfg = yaml.safe_load((QUICKSTART / "compose.yaml").read_text())
    for mount in cfg["services"]["initialize"]["volumes"]:
        (tmp_path / mount.split(":", 1)[1].lstrip("/")).mkdir(parents=True)
    source = cfg["services"]["initialize"]["command"][-1]
    source = source.replace('"/bootstrap/', f'"{tmp_path}/bootstrap/')
    source = source.replace('"/configs', f'"{tmp_path}/configs')
    monkeypatch.setenv("BEACON_RUNTIME_BIND_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("BEACON_RUNTIME_HTTPS_PORT", "19444")
    monkeypatch.delenv("BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD", raising=False)
    monkeypatch.setattr(os, "fchown", lambda *args: None)

    names = ("OWNER_DB_PASSWORD", "APP_DB_PASSWORD", "SOURCE_DB_PASSWORD",
             "TENANT_ID", "OPERATOR_ID", "OPERATOR_HASH", "SESSION_KEY", "EVALUATOR_ID")
    legacy = {f"BEACON_RUNTIME_{name}": f"legacy-synthetic-{name}" for name in names}
    master = tmp_path / "bootstrap" / "installation.json"

    def run():
        original_mask = os.umask(0o077)
        try:
            exec(compile(source, "quickstart-initialize", "exec"), {})
        finally:
            os.umask(original_mask)

    return master, legacy, run


def test_prebuilt_upgrade_preserves_existing_credentials_and_reuses_new_ones(
    monkeypatch, tmp_path, initializer
):
    master, legacy, run = initializer
    master.write_text(json.dumps(legacy))
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: pytest.fail("Legacy installation must not regenerate credentials")
    )
    run()
    upgraded = json.loads(master.read_text())
    assert {key: upgraded[key] for key in legacy} == legacy
    assert len({upgraded[key] for key in OPTIONAL_DB_KEYS}) == len(OPTIONAL_DB_KEYS)
    backup = json.loads((tmp_path / "configs/backup/service.json").read_text())
    assert set(backup) == {
        "BEACON_RUNTIME_TENANT_ID",
        "BEACON_RUNTIME_OPERATOR_ID",
        "BEACON_RUNTIME_EVALUATOR_ID",
        "BEACON_RUNTIME_BACKUP_DB_PASSWORD",
    }
    assert backup["BEACON_RUNTIME_BACKUP_DB_PASSWORD"] == upgraded["BEACON_RUNTIME_BACKUP_DB_PASSWORD"]
    assert "BEACON_RUNTIME_BACKUP_DB_PASSWORD" not in json.loads(
        (tmp_path / "configs/web/service.json").read_text()
    )
    assert master.stat().st_mode & 0o777 == 0o600
    for target, key in zip(("smtp", "recovery-mail", "recovery-cleanup"), OPTIONAL_DB_KEYS):
        projection = tmp_path / "configs" / target / "service.json"
        assert json.loads(projection.read_text()) == {key: upgraded[key]}
        assert projection.stat().st_mode & 0o777 == 0o600
    run()
    assert json.loads(master.read_text()) == upgraded


def test_prebuilt_first_run_projects_generated_secrets_without_storing_password(
    monkeypatch, tmp_path, initializer, capsys
):
    master, legacy, run = initializer
    generated = legacy | {key: f"synthetic-new-{key}" for key in OPTIONAL_DB_KEYS}
    password = "synthetic-first-run-password"
    monkeypatch.setenv("BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD", password)

    def fake_configure(args, **kwargs):
        assert args[1:] == ["-m", "tools.compose_service", "configure"]
        assert kwargs["input"] == password + "\n"
        assert "BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD" not in os.environ
        return SimpleNamespace(
            returncode=0, stdout="\n".join(f"{key}={value}" for key, value in generated.items())
        )

    monkeypatch.setattr(subprocess, "run", fake_configure)
    monkeypatch.setenv("BEACON_RUNTIME_BIND_ADDRESS", "192.168.1.10")
    monkeypatch.setenv("BEACON_RUNTIME_HTTPS_PORT", "29444")
    run()
    output = capsys.readouterr()
    assert "https://192.168.1.10:29444" in output.out
    assert "initial-password" not in output.out and password not in str(output)
    values = json.loads(master.read_text())
    assert values["BEACON_RUNTIME_SEED_HASH"] == generated["BEACON_RUNTIME_OPERATOR_HASH"]
    assert values["BEACON_RUNTIME_OPERATOR_HASH"] != values["BEACON_RUNTIME_SEED_HASH"]
    assert "BEACON_RUNTIME_INITIAL_KEY" not in values
    assert not (master.parent / "initial-password").exists()
    assert all(password not in p.read_text() for p in tmp_path.rglob("*.json"))


def test_prebuilt_never_replaces_missing_master_for_existing_install(monkeypatch, tmp_path, initializer):
    master, _, run = initializer
    (tmp_path / "configs" / "web" / "service.json").write_text("{}")
    monkeypatch.setenv("BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD", "synthetic-first-run-password")
    with pytest.raises(SystemExit, match="Bootstrap state is missing"):
        run()
    assert not master.exists()


@pytest.mark.parametrize(("directory", "port"), [(Path("."), 8443), (QUICKSTART, 19444)])
def test_production_firewall_contract(directory, port):
    config = yaml.safe_load((directory / "compose.yaml").read_text())
    services = config["services"]
    assert config["networks"]["database"]["internal"] is True
    assert services["db"]["networks"] == ["database"]
    assert {name for name, service in services.items() if service.get("ports")} == {"web"}
    assert services["web"]["ports"] == [
        "${BEACON_BIND_ADDRESS:-${BEACON_RUNTIME_BIND_ADDRESS:-127.0.0.1}}:"
        "${BEACON_HTTPS_PORT:-${BEACON_RUNTIME_HTTPS_PORT:-" + str(port) + "}}:8443"
    ]
    assert {name: service["profiles"] for name, service in services.items()
            if "profiles" in service} == {
        **({"initial-password": ["host-admin"], "recover": ["host-admin"]}
           if directory == QUICKSTART else {}),
    }
    offline = yaml.safe_load((directory / "compose.offline.yaml").read_text())["services"]
    for worker in ("checker", "checker-plan", "smtp"):
        assert offline[worker]["profiles"] == [worker.split("-")[0]]
    assert "smtp_heartbeat:/var/lib/beacon/smtp-heartbeat:ro" in services["web"]["volumes"]
    assert "smtp_heartbeat:/var/lib/beacon/smtp-heartbeat" in services["smtp"]["volumes"]
    assert "smtp_settings:/var/lib/beacon/smtp-settings:ro" in services["smtp"]["volumes"]
    feeds = {"fortinet", "fortinet-history", "kev", "cisco", "fortios-catalog", "fortinet-lifecycle", "msrc",
             "vendor-catalog", "cvelist"}
    assert offline["web"]["environment"]["BEACON_MSRC_SYNC_AVAILABLE"] == "0"
    assert set(services["msrc"]["networks"]) == {"database", "egress"}
    assert not services["msrc"].get("ports")
    assert {name for name, service in offline.items()
            if service.get("profiles") == ["enable-public-advisories"]} == feeds
    graph_workers = {"entra-sync"} if directory == QUICKSTART else set()
    assert {name for name, service in services.items()
            if "egress" in service.get("networks", [])} == (feeds - {"cvelist"}) | {
                "checker", "smtp", "recovery-mail",
            } | graph_workers
    assert services["cvelist"]["networks"] == ["database"]
    assert "cvelist_cache:/var/lib/beacon/cvelist:ro" in services["cvelist"]["volumes"]
    assert set(services["vendor-catalog"]["networks"]) == {"database", "egress"}
    assert "cvelist_cache:/var/lib/beacon/cvelist" in services["vendor-catalog"]["volumes"]
    if graph_workers:
        assert offline["entra-sync"]["profiles"] == ["entra-sync"]
        assert offline["web"]["environment"]["BEACON_ENTRA_SYNC_AVAILABLE"] == "0"
        worker = services["entra-sync"]
        assert set(worker["networks"]) == {"database", "egress"}
        assert worker["read_only"]
        assert set(worker["volumes"]) == {
            "entra_sync_config:/run/beacon/entra-sync-config:ro",
            "entra_graph_settings:/var/lib/beacon/entra-graph-settings:ro",
        }
        assert "entra_graph_settings:/var/lib/beacon/entra-graph-settings" in services["web"]["volumes"]


@pytest.mark.parametrize("blank", [None, "", "   "])
def test_generated_is_private_and_stable(initializer, monkeypatch, tmp_path, capsys, blank):
    from beacon.local_auth import verify_password
    from tools.initial_password import derive_password

    master, _, run = initializer
    if blank is not None:
        monkeypatch.setenv("BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD", blank)
    run()
    values = json.loads(master.read_text())
    output = capsys.readouterr()
    assert "https://127.0.0.1:19444" in output.out and "only on the Docker host" in output.out
    assert "docker compose --profile host-admin run --rm --no-deps initial-password" in output.out
    assert all(value not in str(output) for value in values.values())
    password = derive_password(values["BEACON_RUNTIME_INITIAL_KEY"], bytes(32))
    assert password not in str(output)
    assert password != derive_password(values["BEACON_RUNTIME_INITIAL_KEY"], bytes(range(32)))
    assert len(password) >= 40 and master.stat().st_mode & 0o777 == 0o600
    assert "BEACON_RUNTIME_SEED_HASH" not in values
    assert not verify_password(password, values["BEACON_RUNTIME_OPERATOR_HASH"])
    assert not (master.parent / "initial-password").exists()
    monkeypatch.setenv("BEACON_RUNTIME_INITIAL_OPERATOR_PASSWORD", "different-explicit-password")
    run()
    assert json.loads(master.read_text()) == values
    restarted = capsys.readouterr()
    assert password not in str(restarted) and "initial-password" not in restarted.out
    assert all(password not in p.read_text() for p in tmp_path.rglob("*.json"))
    services = yaml.safe_load((QUICKSTART / "compose.yaml").read_text())["services"]
    assert services["initial-password"]["logging"]["driver"] == "none"
    assert {name for name, spec in services.items() if any(
        str(mount).startswith("bootstrap_config:") for mount in spec.get("volumes", [])
    )} == {"initialize", "initial-password", "recover"}
    web = json.loads((tmp_path / "configs/web/service.json").read_text())
    assert (
        "BEACON_RUNTIME_INITIAL_KEY" not in web and web["BEACON_RUNTIME_BOOTSTRAP_DATABASE_CREDENTIAL"] == "1"
    )


def test_link_sending_services_share_canonical_https_origin():
    services = yaml.safe_load((QUICKSTART / "compose.yaml").read_text())["services"]
    origin = services["web"]["environment"]["BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN"]
    assert services["smtp"]["environment"]["BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN"] == origin
    assert services["recovery-mail"]["environment"]["BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN"] == origin
    assert "BEACON_LOCAL_RECOVERY_ORIGIN" in origin and "BEACON_HTTPS_PORT" in origin
