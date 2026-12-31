import ipaddress
from uuid import uuid4

import pytest
from cryptography import x509

from tools import compose_service


@pytest.mark.parametrize("value", ["0.0.0.0", "127.0.0.2", "172.32.0.1", "8.8.8.8", "::1", "nas"])
def test_compose_rejects_non_lan_bind_addresses(monkeypatch, value):
    monkeypatch.setenv("BEACON_RUNTIME_BIND_ADDRESS", value)
    with pytest.raises(ValueError):
        compose_service.bind_address()


@pytest.mark.parametrize("address", ["127.0.0.1", "192.168.10.2", "10.1.0.2", "172.20.1.2"])
def test_compose_certificate_covers_bind_address_and_healthcheck(monkeypatch, tmp_path, address):
    monkeypatch.setenv("BEACON_RUNTIME_BIND_ADDRESS", address)
    monkeypatch.setattr(compose_service, "TLS", tmp_path)

    compose_service.initialize_tls()
    pem = (tmp_path / "server.crt").read_bytes()
    cert = x509.load_pem_x509_certificate(pem)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert set(names.value.get_values_for_type(x509.IPAddress)) == {
        ipaddress.IPv4Address(address),
        ipaddress.IPv4Address("127.0.0.1"),
    }
    assert (tmp_path / "server.key").stat().st_mode & 0o777 == 0o600

    compose_service.initialize_tls()
    assert (tmp_path / "server.crt").read_bytes() == pem
    monkeypatch.setenv("BEACON_RUNTIME_BIND_ADDRESS", "192.168.11.3")
    with pytest.raises(ValueError, match="does not cover"):
        compose_service.initialize_tls()
    assert (tmp_path / "server.crt").read_bytes() == pem


@pytest.mark.parametrize(("service", "module", "flag", "options"), [
    ("cisco", "tools.run_cisco_source_worker", "BEACON_ENABLE_CISCO_WORKER",
     ("--supported-families", "--include-history")),
    ("fortinet", "tools.run_fortinet_source_worker", "BEACON_ENABLE_SOURCE_WORKER", ()),
    ("kev", "tools.run_kev_source_worker", "BEACON_ENABLE_KEV_WORKER", ()),
])
def test_compose_source_entrypoint(monkeypatch, service, module, flag, options):
    monkeypatch.setattr("sys.argv", ["compose_service", service])
    monkeypatch.setenv("BEACON_RUNTIME_SOURCE_DB_PASSWORD", "s" * 48)
    calls = []

    def capture(module, *args, env):
        calls.append((module, args, env))

    monkeypatch.setattr(compose_service, "exec_python", capture)
    compose_service.main()
    assert len(calls) == 1
    actual_module, actual_args, env = calls[0]
    assert (actual_module, actual_args) == (module, (compose_service.SOURCE_DIR, *options))
    assert set(env) == {flag, "BEACON_DATABASE_URL"}
    assert env[flag] == "1"


@pytest.mark.parametrize("enabled", ["0", "1"])
def test_fortinet_history_compose_is_independent_and_explicit(monkeypatch, enabled):
    monkeypatch.setattr("sys.argv", ["compose_service", "fortinet-history"])
    monkeypatch.setenv("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED", enabled)
    calls = []

    def capture(module, *args, env):
        calls.append((module, args, env))

    monkeypatch.setattr(compose_service, "exec_python", capture)
    if enabled == "0":
        monkeypatch.delenv("BEACON_RUNTIME_SOURCE_DB_PASSWORD", raising=False)
        compose_service.main()
        assert calls == []
        return
    monkeypatch.setenv("BEACON_RUNTIME_SOURCE_DB_PASSWORD", "s" * 48)
    compose_service.main()
    assert len(calls) == 1
    module, args, env = calls[0]
    assert module == "tools.run_fortinet_history_worker"
    assert args == (compose_service.SOURCE_DIR + "/fortinet-history",
                    "--limit", "20", "--interval-seconds", "180", "--refresh-seconds", "604800")
    assert set(env) == {"BEACON_ENABLE_HISTORY_WORKER", "BEACON_DATABASE_URL"}
    assert env["BEACON_ENABLE_HISTORY_WORKER"] == "1"
    assert "beacon_ingest:" in env["BEACON_DATABASE_URL"]


def test_entra_overlay_reads_web_only_credential_and_sets_default_workspace(monkeypatch, tmp_path):
    tenant, client, workspace = (str(uuid4()) for _ in range(3))
    monkeypatch.setenv("BEACON_RUNTIME_AUTH_MODE", "oidc")
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_TENANT_ID", tenant)
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_CLIENT_ID", client)
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_PUBLIC_ORIGIN", "https://sso.example.test:19445")
    monkeypatch.setenv("BEACON_RUNTIME_TENANT_ID", workspace)
    operator, viewer = str(uuid4()), str(uuid4())
    monkeypatch.setenv("BEACON_RUNTIME_OPERATOR_ID", operator)
    monkeypatch.setenv("BEACON_RUNTIME_OPERATOR_HASH", "test")
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_TEST_VIEWER_ID", viewer)
    secret_file = tmp_path / "secret"
    credential = "synthetic-entra-test-secret-value-1234"
    secret_file.write_text(credential + "\n")
    monkeypatch.setattr(compose_service, "ENTRA_SECRET", secret_file)
    settings = compose_service.web_auth_env(19445)
    assert settings == {
        "BEACON_AUTH_MODE": "oidc",
        "BEACON_ENTRA_VIEWER_ID": viewer,
        "BEACON_LOCAL_USERNAME": "operator",
        "BEACON_LOCAL_PASSWORD_HASH": "test",
        "BEACON_BOOTSTRAP_DATABASE_CREDENTIAL": "0",
        "BEACON_LOCAL_PRINCIPAL_ID": operator,
        "BEACON_LOCAL_CUSTOMER_TENANT_ID": workspace,
        "BEACON_PUBLIC_ORIGIN": "https://sso.example.test:19445",
        "BEACON_ENTRA_TENANT_ID": tenant,
        "BEACON_ENTRA_CLIENT_ID": client,
        "BEACON_ENTRA_CLIENT_SECRET": credential,
        "BEACON_ENTRA_DEFAULT_WORKSPACE_ID": workspace,
    }
    secret_file.write_text("invalid")
    with pytest.raises(ValueError, match="secret file"):
        compose_service.web_auth_env(19445)


def test_local_mode_does_not_read_entra_settings(monkeypatch):
    monkeypatch.delenv("BEACON_RUNTIME_AUTH_MODE", raising=False)
    monkeypatch.setenv("BEACON_RUNTIME_BIND_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("BEACON_RUNTIME_OPERATOR_HASH", "test")
    monkeypatch.setenv("BEACON_RUNTIME_OPERATOR_ID", str(uuid4()))
    monkeypatch.setenv("BEACON_RUNTIME_TENANT_ID", str(uuid4()))
    settings = compose_service.web_auth_env(19444)
    assert settings["BEACON_AUTH_MODE"] == "local"
    assert not any("ENTRA" in name for name in settings)


def test_entra_viewer_is_a_distinct_explicit_identity(monkeypatch):
    workspace, operator, evaluator, viewer = (uuid4() for _ in range(4))
    monkeypatch.setenv("BEACON_RUNTIME_AUTH_MODE", "oidc")
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_TEST_VIEWER_ID", str(operator))
    with pytest.raises(ValueError, match="distinct"):
        compose_service.entra_test_viewer(workspace, operator, evaluator)
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_TEST_VIEWER_ID", str(viewer))
    assert compose_service.entra_test_viewer(workspace, operator, evaluator) == viewer


def test_base_application_assignment_grants_do_not_require_password_recovery():
    assert set(compose_service.ASSIGNMENT_APP_GRANTS) <= set(compose_service.APP_GRANTS)
    assert "EXECUTE ON FUNCTION public.record_assignment_notice(uuid,uuid,uuid,uuid)" in (
        compose_service.APP_GRANTS)
    assert "EXECUTE ON FUNCTION public.known_entra_assignment_targets(uuid,uuid)" in (
        compose_service.APP_GRANTS)
    assert not set(compose_service.RECOVERY_APP_GRANTS) & set(compose_service.APP_GRANTS)
    assert not set(compose_service.ASSIGNMENT_APP_GRANTS) & set(compose_service.SOURCE_GRANTS)
