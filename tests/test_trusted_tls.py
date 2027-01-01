"""Synthetic CA/key fixtures only; verify real native TLS and fail-closed staging."""

from __future__ import annotations

import json
import os
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from beacon import tls_config
from beacon.local_recovery import _validate_origin
from tools import compose_service

ORIGIN = "https://beacon.example.test"
NOW = datetime.now(UTC)
PEM = serialization.Encoding.PEM


def issue(name, key, *, issuer=None, issuer_key=None, ca=False, expired=False, hostname=None, server=True):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer = issuer_key or key
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=30))
        .not_valid_after(NOW + timedelta(days=-1 if expired else 90))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=1 if ca else None), critical=True)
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
    if hostname:
        cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
    if not ca:
        cert = cert.add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
    return cert.sign(signer, hashes.SHA256())


def key():
    return ec.generate_private_key(ec.SECP256R1())


def bundle(
    path: Path, *, hostname="beacon.example.test", expired=False, server=True, root=None, root_key=None
):
    path.mkdir(mode=0o700)
    root_key = root_key or key()
    root = root or issue("Synthetic root", root_key, ca=True)
    intermediate_key, leaf_key = key(), key()
    intermediate = issue(
        "Synthetic intermediate", intermediate_key, issuer=root, issuer_key=root_key, ca=True
    )
    leaf = issue(
        "Synthetic HTTPS",
        leaf_key,
        issuer=intermediate,
        issuer_key=intermediate_key,
        expired=expired,
        hostname=hostname,
        server=server,
    )
    (path / "ca.pem").write_bytes(root.public_bytes(PEM))
    (path / "fullchain.pem").write_bytes(leaf.public_bytes(PEM) + intermediate.public_bytes(PEM))
    path_key = path / "server.key"
    path_key.write_bytes(
        leaf_key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    path_key.chmod(0o600)
    return root, root_key, leaf


@pytest.mark.parametrize(
    "bad",
    [
        "http://beacon.example.test",
        "https://beacon.example.test/",
        "https://BEACON.example.test",
        "https://user@beacon.example.test",
        "https://beacon.example.test/#x",
        "https://beacon.example.test:0",
        "https://beacon.example.test:99999",
        "https://beacon.example.test?x",
        "https://beacon_example.test",
        "https://beacon.example.test:",
    ],
)
def test_origin_rejects_noncanonical_authority(bad):
    with pytest.raises(ValueError):
        tls_config.canonical_origin(bad)


def test_canonical_direct_origin_port_and_recovery(monkeypatch):
    monkeypatch.setenv("BEACON_RUNTIME_TLS_MODE", "deployment-managed")
    monkeypatch.setenv("BEACON_RUNTIME_PUBLIC_ORIGIN", ORIGIN + ":443")
    monkeypatch.setenv("BEACON_RUNTIME_HTTPS_PORT", "443")
    assert compose_service.host_port() == 443
    assert compose_service.native_origin() == ORIGIN
    assert _validate_origin(ORIGIN + ":443") == ORIGIN
    monkeypatch.delenv("BEACON_RUNTIME_PUBLIC_ORIGIN")
    with pytest.raises(ValueError, match="requires"):
        compose_service.native_origin()
    monkeypatch.setenv("BEACON_RUNTIME_HTTPS_PORT", "80")
    with pytest.raises(ValueError):
        compose_service.host_port()


@pytest.mark.parametrize(
    "fault",
    [
        "expired",
        "wrong-san",
        "client-only",
        "key-mismatch",
        "no-intermediate",
        "wrong-trust",
        "world-readable",
        "symlink",
        "extra-pem",
        "swapped-chain",
    ],
)
def test_managed_validation_rejects_invalid_candidate_without_changing_original(tmp_path, fault):
    old = tmp_path / "old"
    root, root_key, previous = bundle(old)
    new = tmp_path / "new"
    bundle(
        new,
        root=root,
        root_key=root_key,
        expired=fault == "expired",
        server=fault != "client-only",
        hostname="wrong.example.test" if fault == "wrong-san" else "beacon.example.test",
    )
    pem, private = new / "fullchain.pem", new / "server.key"
    chain = x509.load_pem_x509_certificates(pem.read_bytes())
    if fault == "key-mismatch":
        private.write_bytes((old / "server.key").read_bytes())
    elif fault == "no-intermediate":
        pem.write_bytes(chain[0].public_bytes(PEM))
    elif fault == "wrong-trust":
        (new / "ca.pem").write_bytes(issue("Other CA", key(), ca=True).public_bytes(PEM))
    elif fault == "world-readable":
        private.chmod(0o644)
    elif fault == "symlink":
        private.unlink()
        private.symlink_to(old / "server.key")
    elif fault == "extra-pem":
        pem.write_bytes(pem.read_bytes() + private.read_bytes())
    elif fault == "swapped-chain":
        pem.write_bytes(b"".join(c.public_bytes(PEM) for c in reversed(chain)))
    with pytest.raises(ValueError):
        tls_config.validate_managed(new, ORIGIN)
    assert tls_config.validate_managed(old, ORIGIN).chain[0] == previous


def test_actual_tls_validated_sni_and_reload(tmp_path, monkeypatch):
    old = tmp_path / "old"
    root, root_key, old_leaf = bundle(old)
    new = tmp_path / "new"
    _, _, new_leaf = bundle(new, root=root, root_key=root_key)
    for i, candidate in enumerate((old, new, old)):
        staged = tmp_path / f"active-{i}"
        validated = tls_config.validate_managed(candidate, ORIGIN)
        chain, private = validated.stage(staged)
        assert private.stat().st_mode & 0o777 == 0o600
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(chain, private)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        results = []

        def serve():
            raw, _ = listener.accept()
            with raw, context.wrap_socket(raw, server_side=True) as conn:
                request = conn.recv(4096)
                results.append((conn.version(), request))
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        tls_config.managed_health(staged, ORIGIN, port=port)
        thread.join(timeout=3)
        assert not thread.is_alive()
        assert results[0][0] in ("TLSv1.2", "TLSv1.3")
        assert b"Host: beacon.example.test" in results[0][1]
        expected = new_leaf if candidate == new else old_leaf
        metadata = validated.metadata(ORIGIN, None)
        assert metadata["sha256_fingerprint"] == expected.fingerprint(hashes.SHA256()).hex(":").upper()
        assert metadata["sans"] == ["beacon.example.test"]
        assert metadata["chain_length"] == 2
        raw = json.dumps(metadata)
        assert "PRIVATE KEY" not in raw and "server.key" not in raw
        monkeypatch.setenv(tls_config.STATUS_ENV, raw)
        assert tls_config.active_status()["sha256_fingerprint"] == metadata["sha256_fingerprint"]
    monkeypatch.delenv(tls_config.STATUS_ENV)
    assert tls_config.active_status() == {"available": False}


def test_managed_setup_and_web_fail_closed_before_db_or_listener(tmp_path, monkeypatch):
    bad = tmp_path / "bad"
    bundle(bad, expired=True)
    monkeypatch.setattr(tls_config, "MANAGED", bad)
    monkeypatch.setenv("BEACON_RUNTIME_TLS_MODE", "deployment-managed")
    monkeypatch.setenv("BEACON_RUNTIME_PUBLIC_ORIGIN", ORIGIN)
    with pytest.raises(ValueError, match="validation failed"):
        compose_service.setup()
    monkeypatch.setattr(
        compose_service,
        "web_auth_env",
        lambda port: {"BEACON_AUTH_MODE": "local", "BEACON_PUBLIC_ORIGIN": ORIGIN},
    )
    monkeypatch.setattr(
        compose_service, "exec_python", lambda *args, **kwargs: pytest.fail("listener started")
    )
    with pytest.raises(ValueError, match="validation failed"):
        compose_service.web()


def test_host_backup_encrypted_pem_round_trip(tmp_path, monkeypatch):
    import io
    import shutil
    import subprocess
    import tarfile

    from tools import backup_installation as backup

    if not shutil.which("gpg"):
        pytest.skip("GPG not available")
    source = tmp_path / "generation"
    _, _, leaf = bundle(source)
    stage = tmp_path / "backup-stage"
    stage.mkdir(mode=0o700)
    for name in ("volumes", "config", "binds"):
        (stage / name).mkdir(mode=0o700)
    with tarfile.open(stage / backup.metadata_path("volumes", "pgdata"), "w") as archive:
        root = tarfile.TarInfo(".")
        root.type = tarfile.DIRTYPE
        root.mode = 0o700
        archive.addfile(root)
        entry = tarfile.TarInfo("./synthetic")
        entry.size = 3
        archive.addfile(entry, io.BytesIO(b"abc"))
    files = [backup.metadata_path("volumes", "pgdata")]
    names = ("fullchain.pem", "server.key", "ca.pem")
    bind_names = [f"web-{i}" for i in range(len(names))]
    for binding, name in zip(bind_names, names, strict=True):
        path = backup.metadata_path("binds", binding)
        shutil.copyfile(source / name, stage / path)
        files.append(path)
    manifest = {
        "format": backup.FORMAT,
        "project": "synthetic-tls",
        "created_at": NOW.isoformat(),
        "images": {"web": "sha256:" + "0" * 64},
        "volumes": ["pgdata"],
        "uninitialized_volumes": [],
        "binds": bind_names,
        "config": [],
        "files": {path: backup.sha256(stage / path) for path in files},
    }
    gpg_home = tmp_path / "gpg-home"
    gpg_home.mkdir(mode=0o700)
    run = subprocess.run

    def synthetic_gpg(args, **kw):
        assert args[0] == "gpg"
        result = run(
            [
                args[0],
                "--homedir",
                str(gpg_home),
                "--batch",
                "--no-symkey-cache",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                *args[1:],
            ],
            input=b"synthetic-test-passphrase-only\n",
            capture_output=True,
            **kw,
        )
        if result.returncode and b"gpg-agent" in result.stderr:
            pytest.skip("This sandbox does not permit the GPG agent socket")
        return result

    monkeypatch.setattr(backup.subprocess, "run", synthetic_gpg)
    output = tmp_path / "encrypted.gpg"
    recovered = tmp_path / "restore-stage"
    recovered.mkdir(mode=0o700)
    previous_umask = os.umask(0o077)
    try:
        backup.make_archive(stage, manifest, output)
        assert b"-----BEGIN PRIVATE KEY-----" not in output.read_bytes()
        assert backup.read_archive(output, recovered) == manifest
        restored = tmp_path / "restored-generation"
        restored.mkdir(mode=0o700)
        for binding, name in zip(bind_names, names, strict=True):
            path = recovered / backup.metadata_path("binds", binding)
            shutil.copyfile(path, restored / name)
            assert (restored / name).read_bytes() == (source / name).read_bytes()
        assert tls_config.validate_managed(restored, ORIGIN).chain[0] == leaf
    finally:
        os.umask(previous_umask)


def test_system_trust_path_and_fingerprint_not_affected_by_pending_host_bytes(tmp_path, monkeypatch):
    root, root_key, leaf = bundle(tmp_path / "old")
    old = tmp_path / "old"
    (old / "ca.pem").unlink()

    class SyntheticSystemStore:
        def get_ca_certs(self, *, binary_form):
            assert binary_form
            return [root.public_bytes(serialization.Encoding.DER)]

    monkeypatch.setattr(tls_config.ssl, "create_default_context", SyntheticSystemStore)
    selected = tls_config.validate_managed(old, ORIGIN)
    status = selected.metadata(ORIGIN, None)
    assert selected.ca_pem is None and selected.chain[0] == leaf
    monkeypatch.setenv(tls_config.STATUS_ENV, json.dumps(status | {"private_key": "never expose this"}))
    _, _, replacement = bundle(tmp_path / "new", root=root, root_key=root_key)
    assert replacement.fingerprint(hashes.SHA256()) != leaf.fingerprint(hashes.SHA256())
    assert tls_config.active_status()["sha256_fingerprint"] == status["sha256_fingerprint"]
    assert "private_key" not in tls_config.active_status()
