"""The real production auth/API boundary returns only serving certificate metadata."""

import json
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import tls_config
from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount, MspGrant
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app

pytestmark = pytest.mark.integration


def test_active_certificate_status_operator_only(tenant_context, monkeypatch):  # noqa: F811
    owner, _, workspace, _, operator, _ = tenant_context
    password = "synthetic-only-password"
    origin = "https://beacon.example.test"
    config = LocalAuthSettings(
        origin,
        "synthetic-tls-session-key-32-chars",
        "operator",
        hash_password(password),
        operator.id,
        workspace,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    viewer = uuid4()
    username = "tls-viewer-" + viewer.hex[:8]
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=viewer, username=username, password_hash=config.password_hash, roles=["viewer"]
            )
        )
    metadata = {
        "available": True,
        "source": "deployment-managed",
        "subject": "CN=synthetic",
        "issuer": "CN=synthetic CA",
        "sans": ["beacon.example.test"],
        "not_before": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        "not_after": (datetime.now(UTC) + timedelta(days=20)).isoformat(),
        "sha256_fingerprint": "AB:" * 31 + "AB",
        "chain_length": 2,
        "public_origin": origin,
        "proxy_origin": None,
        "days_remaining": 20,
        "renewal_warning": True,
    }
    monkeypatch.setenv(tls_config.STATUS_ENV, json.dumps(metadata | {"private_key": "synthetic-not-for-api"}))
    path = "/api/settings/tls"
    with (
        TestClient(create_production_app(settings), base_url=origin) as admin,
        TestClient(create_production_app(settings), base_url=origin) as reader,
        TestClient(create_production_app(settings), base_url=origin) as anonymous,
    ):
        assert anonymous.get(path).status_code == 403
        for client, name in ((admin, config.username), (reader, username)):
            assert (
                client.post(
                    "/auth/local/login",
                    headers={"Origin": origin},
                    json={"username": name, "password": password},
                ).status_code
                == 204
            )
        assert reader.get(path).status_code == 403
        data = admin.get(path).json()
        assert data.keys() == metadata.keys()
        assert data["source"] == "deployment-managed"
        assert data["sha256_fingerprint"] == metadata["sha256_fingerprint"]
        assert data["renewal_warning"] is True
        assert "private" not in json.dumps(data).lower() and "server.key" not in json.dumps(data)
        assert admin.put(path, json={}).status_code == 405
        assert admin.post(path, json={}).status_code == 405
        monkeypatch.delenv(tls_config.STATUS_ENV)
        assert admin.get(path).json() == {"available": False}


def test_production_api_over_real_trusted_https(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    import http.client
    import socket
    import ssl
    import threading
    import time

    import uvicorn
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    owner, _, workspace, _, operator, _ = tenant_context
    password = "synthetic-only-password"
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    host = "beacon.example.test"
    origin = f"https://{host}:{port}"
    now = datetime.now(UTC)
    root_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic trust CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])

    def builder(subject, issuer, key, signer, *, ca):
        value = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca,
                    crl_sign=ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        if not ca:
            value = value.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            value = value.add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
        return value.sign(signer, hashes.SHA256())

    root = builder(root_name, root_name, root_key, root_key, ca=True)
    leaf = builder(leaf_name, root_name, leaf_key, root_key, ca=False)
    pem = serialization.Encoding.PEM
    (tmp_path / "ca.pem").write_bytes(root.public_bytes(pem))
    (tmp_path / "fullchain.pem").write_bytes(leaf.public_bytes(pem))
    private = tmp_path / "server.key"
    private.write_bytes(
        leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    private.chmod(0o600)
    cert = tls_config.validate_managed(tmp_path, origin)
    chain, private = cert.stage(tmp_path / "active")
    metadata = cert.metadata(origin, None)
    monkeypatch.setenv(tls_config.STATUS_ENV, json.dumps(metadata))
    local = LocalAuthSettings(
        origin,
        "synthetic-https-session-key-32-chars",
        "operator",
        hash_password(password),
        operator.id,
        workspace,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], local, True)
    app = create_production_app(settings)
    server = uvicorn.Server(
        uvicorn.Config(
            app, ssl_certfile=str(chain), ssl_keyfile=str(private), log_level="warning", access_log=False
        )
    )
    worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    worker.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.03)
        assert server.started
        assert server.config.ssl.minimum_version >= ssl.TLSVersion.TLSv1_2
        tls_config.managed_health(tmp_path / "active", origin, port=port)

        class LoopbackHTTPS(http.client.HTTPSConnection):
            def connect(self):
                raw = socket.create_connection(("127.0.0.1", port), timeout=3)
                self.sock = self._context.wrap_socket(raw, server_hostname=self.host)

        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            context = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
            context.minimum_version = context.maximum_version = version
            client = LoopbackHTTPS(host, port, context=context)
            client.connect()
            assert client.sock.version() in ("TLSv1.2", "TLSv1.3")
            assert client.sock.getpeercert(binary_form=True) == leaf.public_bytes(serialization.Encoding.DER)
            client.request(
                "POST",
                "/auth/local/login",
                body=json.dumps({"username": "operator", "password": password}),
                headers={"Origin": origin, "Content-Type": "application/json"},
            )
            response = client.getresponse()
            assert response.status == 204
            cookies = "; ".join(
                value.split(";", 1)[0]
                for name, value in response.getheaders()
                if name.lower() == "set-cookie"
            )
            response.read()
            assert cookies and "__Host-" in cookies
            client.request("GET", "/api/settings/tls", headers={"Cookie": cookies})
            response = client.getresponse()
            assert response.status == 200
            body = json.loads(response.read())
            assert (
                body["sha256_fingerprint"] == metadata["sha256_fingerprint"]
                and body["public_origin"] == origin
            )
            client.close()
        for context, hostname in (
            (ssl.create_default_context(), host),
            (ssl.create_default_context(cafile=str(tmp_path / "ca.pem")), "wrong.example.test"),
        ):
            with pytest.raises(ssl.SSLCertVerificationError):
                LoopbackHTTPS(hostname, port, context=context).connect()
    finally:
        server.should_exit = True
        worker.join(timeout=5)
        listener.close()
        assert not worker.is_alive()
