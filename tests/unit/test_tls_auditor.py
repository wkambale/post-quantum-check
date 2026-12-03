from __future__ import annotations

import contextlib
import json
import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from post_quantum_check import (
    CheckStatus,
    Profile,
    Severity,
    TlsProbeResult,
    audit_tls_endpoints,
)
from post_quantum_check.auditors.tls import (
    _openssl_supports_pqc_groups,
    evaluate_tls_probe,
    parse_host_target,
    parse_openssl_s_client_output,
    probe_tls_openssl,
    probe_tls_stdlib,
)
from post_quantum_check.cli import main


def test_parse_host_target_variants_and_rejections() -> None:
    assert parse_host_target("api.example.com") == ("api.example.com", 443)
    assert parse_host_target("api.example.com:8443") == ("api.example.com", 8443)
    assert parse_host_target("https://api.example.com:9443/v1") == (
        "api.example.com",
        9443,
    )
    assert parse_host_target("[::1]:8443") == ("::1", 8443)
    assert parse_host_target("[::1]") == ("::1", 443)

    for bad in ("", "http://example.com", "bad host", "host:99999", "host:abc", "[::1"):
        with pytest.raises(ValueError):
            parse_host_target(bad)


def test_parse_openssl_s_client_output_hybrid_and_classical() -> None:
    sample_pqc = """
CONNECTED(00000003)
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 256 bit
Peer signature type: ECDSA
Negotiated TLS1.3 group: X25519MLKEM768
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Verify return code: 0 (ok)
"""
    parsed = parse_openssl_s_client_output("api.example.com", 443, sample_pqc)
    assert parsed.connected is True
    assert parsed.protocol == "TLSv1.3"
    assert parsed.cipher == "TLS_AES_256_GCM_SHA384"
    assert parsed.key_exchange_group == "X25519MLKEM768"
    assert parsed.peer_sig_type == "ECDSA"
    assert parsed.cert_key_bits == 256
    assert parsed.verified is True

    findings, assets = evaluate_tls_probe(parsed, Profile.HYBRID)
    by_id = {f.id: f for f in findings}
    assert by_id["TLS-PROTOCOL-TLS13"].status == CheckStatus.PASS
    assert by_id["TLS-KEX-PQC"].status == CheckStatus.PASS
    assert by_id["TLS-CIPHER-AEAD"].status == CheckStatus.PASS
    assert len(assets) == 2

    # Under CNSA 2.0, X25519MLKEM768 warns to upgrade to 1024
    cnsa_findings, _ = evaluate_tls_probe(parsed, Profile.CNSA2)
    assert {f.id: f.status for f in cnsa_findings}["TLS-KEX-PQC"] == CheckStatus.WARN


def test_evaluate_tls_probe_flags_classical_legacy_and_weak_ciphers() -> None:
    classical = TlsProbeResult(
        host="legacy.example.com",
        port=443,
        connected=True,
        protocol="TLSv1.2",
        cipher="ECDHE-RSA-AES128-GCM-SHA256",
        key_exchange_group="X25519",
        peer_sig_type="RSA",
        cert_key_bits=1024,
        verified=False,
    )
    findings, _ = evaluate_tls_probe(classical, Profile.HYBRID)
    by_id = {f.id: f for f in findings}
    assert by_id["TLS-PROTOCOL-TLS12"].status == CheckStatus.WARN
    assert by_id["TLS-KEX-CLASSICAL"].status == CheckStatus.FAIL
    assert by_id["TLS-KEX-CLASSICAL"].severity == Severity.HIGH
    assert by_id["TLS-CIPHER-AES128"].status == CheckStatus.WARN
    assert by_id["TLS-CERT-VERIFY"].status == CheckStatus.FAIL
    assert by_id["TLS-CERT-WEAK-KEY"].severity == Severity.CRITICAL

    broken = TlsProbeResult(
        host="old.example.com",
        port=443,
        connected=True,
        protocol="TLSv1.0",
        cipher="AES256-CBC-SHA",
        key_exchange_group=None,
        verified=True,
        probe_method="stdlib-ssl",
    )
    broken_ids = {f.id: f for f in evaluate_tls_probe(broken, Profile.HYBRID)[0]}
    assert broken_ids["TLS-PROTOCOL-LEGACY"].severity == Severity.CRITICAL
    assert broken_ids["TLS-KEX-UNVERIFIED"].status == CheckStatus.WARN
    assert broken_ids["TLS-CIPHER-WEAK"].severity == Severity.CRITICAL

    chacha_pqc = TlsProbeResult(
        host="pq.example.com",
        port=443,
        connected=True,
        protocol="TLSv1.3",
        cipher="TLS_CHACHA20_POLY1305_SHA256",
        key_exchange_group="SecP384r1MLKEM1024",
        peer_sig_type="ML-DSA-87",
        cert_key_bits=2592,
        verified=True,
    )
    cnsa_ids = {f.id: f for f in evaluate_tls_probe(chacha_pqc, Profile.CNSA2)[0]}
    assert cnsa_ids["TLS-KEX-PQC"].status == CheckStatus.PASS
    assert cnsa_ids["TLS-CIPHER-CNSA2"].status == CheckStatus.WARN
    assert cnsa_ids["TLS-CERT-PQC"].status == CheckStatus.PASS

    failed = TlsProbeResult(
        host="down.example.com",
        port=443,
        connected=False,
        error="Connection refused",
    )
    failed_findings, _ = evaluate_tls_probe(failed, Profile.HYBRID)
    assert failed_findings[0].id == "TLS-CONNECT-FAIL"


def test_audit_tls_endpoints_and_cli_with_injected_prober(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_prober(
        host: str, port: int, timeout: float, ca_file: str | None
    ) -> TlsProbeResult:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=True,
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            key_exchange_group="X25519MLKEM768",
            verified=True,
        )

    findings, assets = audit_tls_endpoints(["api.example.com"], prober=fake_prober)
    assert any(f.id == "TLS-KEX-PQC" and f.status == CheckStatus.PASS for f in findings)
    assert len(assets) == 2

    monkeypatch.setattr(
        "post_quantum_check.auditors.tls.default_tls_prober", fake_prober
    )
    assert main(["tls", "api.example.com", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["readiness_score"] == 100


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not installed")
def test_live_local_tls_server_probe_end_to_end(tmp_path: Path) -> None:
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with (
                contextlib.suppress(OSError),
                server_ctx.wrap_socket(conn, server_side=True) as tls_conn,
            ):
                tls_conn.settimeout(0.5)
                with contextlib.suppress(OSError):
                    tls_conn.recv(16)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        stdlib_res = probe_tls_stdlib("127.0.0.1", port, ca_file=str(cert_path))
        assert stdlib_res.connected is True
        assert stdlib_res.protocol == "TLSv1.3"
        assert stdlib_res.verified is True

        if _openssl_supports_pqc_groups():
            openssl_res = probe_tls_openssl("127.0.0.1", port, ca_file=str(cert_path))
            assert openssl_res.connected is True
            assert openssl_res.protocol == "TLSv1.3"
            assert openssl_res.verified is True
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2.0)
