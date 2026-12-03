from __future__ import annotations

import re
import shutil
import socket
import ssl
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlparse

from post_quantum_check.models import (
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
)
from post_quantum_check.policy import get_policy, parse_semver, version_at_least

_HOST_SAFE_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")
_PROTOCOL_RE = re.compile(r"(?:Protocol(?:\s+version)?\s*:\s*)(TLSv[\d.]+|SSLv[\d.]+)")
_CIPHER_RE = re.compile(
    r"(?:Cipher\s+is\s+|Cipher(?:suite)?\s*:\s*)(?!0000\b|\(NONE\))([A-Za-z0-9_\-]+)"
)
_GROUP_RE = re.compile(
    r"(?:Negotiated TLS1\.3 group|Server Temp Key)\s*:\s*([A-Za-z0-9_\-]+)"
)
_PEER_SIG_RE = re.compile(r"Peer signature type\s*:\s*([A-Za-z0-9_\-]+)")
_CERT_BITS_RE = re.compile(r"Server public key is\s+(\d+)\s+bit")
_VERIFY_CODE_RE = re.compile(r"Verify return code:\s*(\d+)")
_DEFAULT_PQC_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:P-256"


@dataclass(frozen=True)
class TlsProbeResult:
    """Normalized outcome of probing a single TLS endpoint."""

    host: str
    port: int
    connected: bool
    protocol: str | None = None
    cipher: str | None = None
    key_exchange_group: str | None = None
    peer_sig_type: str | None = None
    cert_key_bits: int | None = None
    verified: bool = False
    probe_method: str = "openssl"
    error: str | None = None


TlsProber = Callable[[str, int, float, str | None], TlsProbeResult]


def parse_host_target(raw: str) -> tuple[str, int]:
    """Parse ``host``, ``host:port``, ``[ipv6]:port``, or ``https://host:port``."""
    text = raw.strip()
    if not text or any(ch in text for ch in ("\x00", "\r", "\n", " ", "\t")):
        raise ValueError(f"Invalid TLS target: {raw!r}")
    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme not in ("https", "tls") or not parsed.hostname:
            raise ValueError(f"Unsupported URL scheme or missing host in {raw!r}")
        host = parsed.hostname
        port = parsed.port or 443
    elif text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"Malformed IPv6 target: {raw!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if not rest:
            port = 443
        elif rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
        else:
            raise ValueError(f"Invalid port in target: {raw!r}")
    elif ":" in text:
        host_part, port_part = text.rsplit(":", 1)
        if not host_part or not port_part.isdigit():
            raise ValueError(f"Invalid host:port target: {raw!r}")
        host = host_part
        port = int(port_part)
    else:
        host = text
        port = 443

    if not _HOST_SAFE_RE.fullmatch(host):
        raise ValueError(f"Unsafe characters in host: {host!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535: {port}")
    return host, port


def parse_openssl_s_client_output(host: str, port: int, output: str) -> TlsProbeResult:
    """Parse ``openssl s_client`` text output into a structured ``TlsProbeResult``."""
    proto_m = _PROTOCOL_RE.search(output)
    cipher_m = _CIPHER_RE.search(output)
    group_m = _GROUP_RE.search(output)
    sig_m = _PEER_SIG_RE.search(output)
    bits_m = _CERT_BITS_RE.search(output)
    verify_m = _VERIFY_CODE_RE.search(output)

    protocol = proto_m.group(1) if proto_m else None
    cipher = cipher_m.group(1) if cipher_m else None
    if cipher == "0000" or cipher == "(NONE)":
        cipher = None
    group = group_m.group(1) if group_m else None
    sig_type = sig_m.group(1) if sig_m else None
    cert_bits = int(bits_m.group(1)) if bits_m else None
    verified = bool(
        (verify_m and verify_m.group(1) == "0") or "Verification: OK" in output
    )
    connected = protocol is not None and cipher is not None
    error = (
        None if connected else "TLS handshake failed or returned no negotiated cipher"
    )
    return TlsProbeResult(
        host=host,
        port=port,
        connected=connected,
        protocol=protocol,
        cipher=cipher,
        key_exchange_group=group,
        peer_sig_type=sig_type,
        cert_key_bits=cert_bits,
        verified=verified,
        probe_method="openssl",
        error=error,
    )


def _openssl_supports_pqc_groups() -> bool:
    openssl_bin = shutil.which("openssl")
    if openssl_bin is None:
        return False
    try:
        proc = subprocess.run(
            [openssl_bin, "version"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    text = (proc.stdout or "") + (proc.stderr or "")
    if "libressl" in text.lower():
        return False
    return version_at_least(parse_semver(text), (3, 5, 0))


def probe_tls_openssl(
    host: str, port: int, timeout: float = 8.0, ca_file: str | None = None
) -> TlsProbeResult:
    """Probe a TLS endpoint using OpenSSL 3.5+ ``s_client`` to test hybrid PQC groups."""
    openssl_bin = shutil.which("openssl")
    if openssl_bin is None:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=False,
            probe_method="openssl",
            error="openssl binary not found on PATH",
        )
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-groups",
        _DEFAULT_PQC_GROUPS,
    ]
    if ca_file:
        cmd.extend(["-CAfile", ca_file])
    else:
        cmd.append("-verify_return_error")
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=False,
            probe_method="openssl",
            error=f"Connection timed out after {timeout:.1f}s",
        )
    except OSError as exc:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=False,
            probe_method="openssl",
            error=str(exc),
        )
    combined = f"{proc.stdout}\n{proc.stderr}"
    return parse_openssl_s_client_output(host, port, combined)


def probe_tls_stdlib(
    host: str, port: int, timeout: float = 8.0, ca_file: str | None = None
) -> TlsProbeResult:
    """Probe a TLS endpoint using Python's built-in ``ssl`` module."""
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    verified = True
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            ctx.wrap_socket(sock, server_hostname=host) as tls_sock,
        ):
            proto = tls_sock.version()
            cipher_tuple = tls_sock.cipher()
            cipher_name = cipher_tuple[0] if cipher_tuple else None
            return TlsProbeResult(
                host=host,
                port=port,
                connected=True,
                protocol=proto,
                cipher=cipher_name,
                key_exchange_group=None,
                verified=verified,
                probe_method="stdlib-ssl",
            )
    except ssl.SSLCertVerificationError as exc:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=False,
            verified=False,
            probe_method="stdlib-ssl",
            error=f"Certificate verification failed: {exc.verify_message}",
        )
    except (OSError, ssl.SSLError) as exc:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=False,
            verified=False,
            probe_method="stdlib-ssl",
            error=str(exc),
        )


def default_tls_prober(
    host: str, port: int, timeout: float = 8.0, ca_file: str | None = None
) -> TlsProbeResult:
    """Prefer OpenSSL 3.5+ CLI for real X25519MLKEM768 negotiation, else fallback to stdlib ssl."""
    if _openssl_supports_pqc_groups():
        return probe_tls_openssl(host, port, timeout=timeout, ca_file=ca_file)
    return probe_tls_stdlib(host, port, timeout=timeout, ca_file=ca_file)


def evaluate_tls_probe(
    result: TlsProbeResult, profile: Profile = Profile.HYBRID
) -> tuple[list[Finding], list[CryptoAsset]]:
    """Evaluate a ``TlsProbeResult`` against the selected PQC policy profile."""
    policy = get_policy(profile)
    target = f"{result.host}:{result.port}"
    findings: list[Finding] = []
    assets: list[CryptoAsset] = []

    if not result.connected:
        findings.append(
            Finding(
                id="TLS-CONNECT-FAIL",
                title="Unable to establish TLS handshake",
                category="tls",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HYGIENE,
                target=target,
                location=target,
                message=result.error or "TLS handshake failed.",
                remediation="Verify hostname, port, reachability, and server certificate chain.",
                metadata={"probe_method": result.probe_method},
            )
        )
        return findings, assets

    # 1. Protocol version check
    proto = result.protocol or "unknown"
    if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
        findings.append(
            Finding(
                id="TLS-PROTOCOL-LEGACY",
                title="Endpoint negotiated deprecated legacy TLS/SSL protocol",
                category="tls",
                severity=Severity.CRITICAL,
                status=CheckStatus.FAIL,
                urgency=Urgency.HNDL_IMMEDIATE,
                target=target,
                location=target,
                algorithm=proto,
                message=f"Negotiated {proto}, which is cryptographically deprecated and cannot support PQC.",
                remediation="Disable TLS 1.0/1.1 immediately and enable TLS 1.3 with X25519MLKEM768.",
            )
        )
    elif proto == "TLSv1.2":
        sev = Severity.HIGH if profile == Profile.CNSA2 else Severity.MEDIUM
        findings.append(
            Finding(
                id="TLS-PROTOCOL-TLS12",
                title="Endpoint negotiated TLS 1.2 instead of TLS 1.3",
                category="tls",
                severity=sev,
                status=(
                    CheckStatus.FAIL if profile == Profile.CNSA2 else CheckStatus.WARN
                ),
                urgency=Urgency.HNDL_IMMEDIATE,
                target=target,
                location=target,
                algorithm="TLSv1.2",
                message="Negotiated TLSv1.2. Hybrid post-quantum X25519MLKEM768 key exchange requires TLS 1.3.",
                remediation="Enable TLS 1.3 on the server/load balancer and configure X25519MLKEM768.",
            )
        )
    else:
        findings.append(
            Finding(
                id="TLS-PROTOCOL-TLS13",
                title="Endpoint supports TLS 1.3",
                category="tls",
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                urgency=Urgency.COMPLIANT,
                target=target,
                location=target,
                algorithm=proto,
                message=f"Negotiated {proto}.",
                remediation="None required.",
            )
        )

    # 2. Key exchange / hybrid PQC group check (HNDL priority)
    group = result.key_exchange_group
    if group is not None:
        upper_group = group.upper()
        is_accepted = any(g.upper() == upper_group for g in policy.accepted_tls_groups)
        is_any_pqc = "MLKEM" in upper_group or "KYBER" in upper_group
        assets.append(
            CryptoAsset(
                name=group,
                asset_type="protocol",
                primitive="tls-kex",
                location=target,
                quantum_safe=is_any_pqc,
                hybrid="X25519" in upper_group
                or "SECP" in upper_group
                or "X448" in upper_group,
                recommended_replacement=(
                    None if is_accepted else policy.preferred_tls_groups[0]
                ),
            )
        )
        if is_accepted:
            findings.append(
                Finding(
                    id="TLS-KEX-PQC",
                    title=f"Endpoint negotiated hybrid post-quantum group {group}",
                    category="tls",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=target,
                    location=target,
                    algorithm=group,
                    message=f"TLS session key exchange protected by {group} against harvest-now, decrypt-later.",
                    remediation="Maintain hybrid group preference alongside classical fallback during transition.",
                )
            )
        elif is_any_pqc:
            findings.append(
                Finding(
                    id="TLS-KEX-PQC",
                    title=f"Endpoint negotiated {group}, below CNSA 2.0 256-bit ML-KEM-1024 target",
                    category="tls",
                    severity=Severity.LOW,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=target,
                    location=target,
                    algorithm=group,
                    message=f"Negotiated {group}; CNSA 2.0 prefers {policy.preferred_tls_groups[0]}.",
                    remediation="Add SecP384r1MLKEM1024 (or X448MLKEM1024) to server TLS groups for CNSA 2.0.",
                )
            )
        else:
            findings.append(
                Finding(
                    id="TLS-KEX-CLASSICAL",
                    title=f"Endpoint negotiated classical-only key exchange ({group})",
                    category="tls",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    urgency=Urgency.HNDL_IMMEDIATE,
                    target=target,
                    location=target,
                    algorithm=group,
                    message=(
                        f"Negotiated classical group {group}. Recorded TLS traffic is vulnerable "
                        "to harvest-now, decrypt-later attacks."
                    ),
                    remediation=(
                        "Upgrade TLS terminator (OpenSSL 3.5+, Go 1.24+, BoringSSL, Nginx, Caddy, Envoy, "
                        f"or CDN edge) and enable `{policy.preferred_tls_groups[0]}`."
                    ),
                    reference="NIST FIPS 203 / IETF draft-ietf-tls-ecdhe-mlkem",
                )
            )
    else:
        findings.append(
            Finding(
                id="TLS-KEX-UNVERIFIED",
                title="Local probe could not inspect negotiated TLS 1.3 PQC group",
                category="tls",
                severity=Severity.LOW,
                status=CheckStatus.WARN,
                urgency=Urgency.HYGIENE,
                target=target,
                location=target,
                message=(
                    "Used Python stdlib ssl fallback because OpenSSL 3.5+ CLI was unavailable; "
                    "X25519MLKEM768 negotiation could not be actively tested."
                ),
                remediation="Install OpenSSL 3.5+ on the scanning host and re-run `post-quantum-check tls`.",
            )
        )

    # 3. Symmetric cipher check
    cipher = result.cipher or ""
    upper_cipher = cipher.upper()
    if cipher:
        is_aes256_gcm = "AES_256_GCM" in upper_cipher or "AES256-GCM" in upper_cipher
        is_chacha = "CHACHA20" in upper_cipher
        is_aes128 = "AES_128" in upper_cipher or "AES128" in upper_cipher
        is_broken = any(
            bad in upper_cipher
            for bad in ("CBC", "RC4", "3DES", "DES", "NULL", "EXPORT")
        )

        assets.append(
            CryptoAsset(
                name=cipher,
                asset_type="algorithm",
                primitive="symmetric-aead",
                location=target,
                quantum_safe=is_aes256_gcm or (is_chacha and profile == Profile.HYBRID),
                hybrid=False,
                recommended_replacement=(
                    None if is_aes256_gcm else "TLS_AES_256_GCM_SHA384"
                ),
            )
        )

        if is_broken:
            findings.append(
                Finding(
                    id="TLS-CIPHER-WEAK",
                    title=f"Endpoint negotiated weak or non-AEAD cipher {cipher}",
                    category="tls",
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    urgency=Urgency.HNDL_IMMEDIATE,
                    target=target,
                    location=target,
                    algorithm=cipher,
                    message=f"Cipher {cipher} is vulnerable or lacks authenticated encryption.",
                    remediation="Restrict server cipher suites to TLS_AES_256_GCM_SHA384 and ECDHE+AESGCM.",
                )
            )
        elif is_aes256_gcm or (is_chacha and profile == Profile.HYBRID):
            findings.append(
                Finding(
                    id="TLS-CIPHER-AEAD",
                    title=f"Endpoint negotiated quantum-resistant 256-bit AEAD cipher {cipher}",
                    category="tls",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=target,
                    location=target,
                    algorithm=cipher,
                    message=f"Negotiated {cipher} providing 128-bit post-quantum symmetric security.",
                    remediation="None required.",
                )
            )
        elif is_chacha and profile == Profile.CNSA2:
            findings.append(
                Finding(
                    id="TLS-CIPHER-CNSA2",
                    title=f"Cipher {cipher} does not match CNSA 2.0 AES-256-GCM mandate",
                    category="tls",
                    severity=Severity.LOW,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=target,
                    location=target,
                    algorithm=cipher,
                    message="CNSA 2.0 specifies AES-256-GCM (TLS_AES_256_GCM_SHA384).",
                    remediation="Prioritize TLS_AES_256_GCM_SHA384 in TLS 1.3 cipher preferences.",
                )
            )
        elif is_aes128:
            findings.append(
                Finding(
                    id="TLS-CIPHER-AES128",
                    title=f"Endpoint negotiated 128-bit cipher {cipher} instead of AES-256-GCM",
                    category="tls",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARN,
                    urgency=Urgency.HYGIENE,
                    target=target,
                    location=target,
                    algorithm=cipher,
                    message=(
                        f"Negotiated {cipher}. Prefer 256-bit AES-256-GCM (TLS_AES_256_GCM_SHA384) "
                        "to preserve a 128-bit post-quantum security margin under Grover's algorithm."
                    ),
                    remediation="Configure TLS 1.3 cipher order to prefer TLS_AES_256_GCM_SHA384.",
                )
            )

    # 4. Certificate verification and authentication key posture
    if not result.verified:
        findings.append(
            Finding(
                id="TLS-CERT-VERIFY",
                title="Endpoint TLS certificate chain failed verification",
                category="tls",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HYGIENE,
                target=target,
                location=target,
                message="Certificate verification against system trust store did not succeed.",
                remediation="Install a valid trusted certificate chain (or pass --ca-file for private enterprise PKI).",
            )
        )
    if result.cert_key_bits is not None and result.peer_sig_type:
        sig_upper = result.peer_sig_type.upper()
        if "RSA" in sig_upper and result.cert_key_bits < 2048:
            findings.append(
                Finding(
                    id="TLS-CERT-WEAK-KEY",
                    title=f"Weak {result.cert_key_bits}-bit RSA certificate key",
                    category="tls",
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    urgency=Urgency.HNDL_IMMEDIATE,
                    target=target,
                    location=target,
                    algorithm=f"RSA-{result.cert_key_bits}",
                    message=f"Server certificate uses a {result.cert_key_bits}-bit RSA key.",
                    remediation="Re-issue certificate immediately with ECDSA P-256/P-384 (or ML-DSA for private PKI).",
                )
            )
        elif "ML-DSA" in sig_upper or "MLDSA" in sig_upper:
            findings.append(
                Finding(
                    id="TLS-CERT-PQC",
                    title=f"Server authenticates with post-quantum {result.peer_sig_type} certificate",
                    category="tls",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=target,
                    location=target,
                    algorithm=result.peer_sig_type,
                    message=f"Certificate signature type {result.peer_sig_type} is quantum-resistant.",
                    remediation="None required.",
                )
            )

    return findings, assets


def audit_tls_endpoints(
    targets: Sequence[str],
    profile: Profile = Profile.HYBRID,
    *,
    timeout: float = 8.0,
    ca_file: str | None = None,
    prober: TlsProber | None = None,
) -> tuple[list[Finding], list[CryptoAsset]]:
    """Audit one or more live TLS endpoints for hybrid PQC key exchange and cipher hygiene."""
    active_prober = default_tls_prober if prober is None else prober
    all_findings: list[Finding] = []
    all_assets: list[CryptoAsset] = []

    for raw_target in targets:
        host, port = parse_host_target(raw_target)
        probe_res = active_prober(host, port, timeout, ca_file)
        findings, assets = evaluate_tls_probe(probe_res, profile=profile)
        all_findings.extend(findings)
        all_assets.extend(assets)

    return all_findings, all_assets
