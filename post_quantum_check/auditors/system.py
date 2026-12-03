from __future__ import annotations

import importlib
import json
import platform
import re
import shutil
import ssl
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from post_quantum_check.models import (
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
)
from post_quantum_check.policy import get_policy, parse_semver, version_at_least

_JAVA_VERSION_RE = re.compile(r'"(\d+)(?:\.(\d+))?(?:\.(\d+))?')
_CURL_OPENSSL_RE = re.compile(r"OpenSSL/(\d+\.\d+\.\d+)")


@dataclass(frozen=True)
class CommandResult:
    """Result of executing a read-only diagnostic command."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def combined(self) -> str:
        return f"{self.stdout}\n{self.stderr}".strip()


CommandRunner = Callable[[Sequence[str], float], CommandResult | None]


def default_command_runner(
    args: Sequence[str], timeout: float = 5.0
) -> CommandResult | None:
    """Run a read-only command safely with no shell interpolation."""
    if not args or shutil.which(args[0]) is None:
        return None
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _os_upgrade_hint(tool: str, os_name: str) -> str:
    lower = os_name.lower()
    if tool == "openssl":
        if "darwin" in lower or "macos" in lower:
            return "Upgrade OpenSSL via Homebrew (`brew install openssl@3`) and link runtimes against OpenSSL 3.5+."
        if "windows" in lower:
            return "Install OpenSSL 3.5+ (for example via winget or Shining Light OpenSSL) and update PATH."
        return "Upgrade your distribution OpenSSL package to 3.5+ (Debian/Ubuntu/Fedora/RHEL) or use a base image with OpenSSL 3.5+."
    if tool == "openssh":
        if "darwin" in lower or "macos" in lower:
            return "Install OpenSSH 10.0+ via Homebrew (`brew install openssh`) so `mlkem768x25519-sha256` is enabled by default."
        if "windows" in lower:
            return "Upgrade Win32-OpenSSH to 10.0+ (`winget install Microsoft.OpenSSH.Beta` or GitHub PowerShell/Win32-OpenSSH releases)."
        return "Upgrade `openssh-client` and `openssh-server` to 10.0+ for default `mlkem768x25519-sha256` hybrid key exchange."
    return f"Upgrade {tool} to a PQC-capable release."


def _audit_openssl(
    runner: CommandRunner,
    profile: Profile,
    os_name: str,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)
    ver_res = runner(["openssl", "version"], 5.0)
    if ver_res is None or ver_res.returncode != 0:
        findings.append(
            Finding(
                id="SYS-OPENSSL-MISSING",
                title="OpenSSL CLI not found on PATH",
                category="system",
                severity=Severity.LOW,
                status=CheckStatus.SKIP,
                urgency=Urgency.HYGIENE,
                target="system:openssl",
                message="Could not locate the `openssl` binary on PATH.",
                remediation=_os_upgrade_hint("openssl", os_name),
            )
        )
        return

    ver_text = ver_res.combined.splitlines()[0].strip() if ver_res.combined else ""
    is_libressl = "libressl" in ver_text.lower()
    ver_tuple = parse_semver(ver_text)
    has_pqc_version = (not is_libressl) and version_at_least(
        ver_tuple, policy.min_openssl_pqc
    )

    kem_res = runner(["openssl", "list", "-kem-algorithms"], 5.0)
    sig_res = runner(["openssl", "list", "-signature-algorithms"], 5.0)
    kem_text = kem_res.stdout if kem_res and kem_res.returncode == 0 else ""
    sig_text = sig_res.stdout if sig_res and sig_res.returncode == 0 else ""

    has_x25519_mlkem768 = "X25519MLKEM768" in kem_text
    has_mlkem1024 = "ML-KEM-1024" in kem_text or "MLKEM1024" in kem_text
    has_mldsa65 = "ML-DSA-65" in sig_text or "MLDSA65" in sig_text
    has_mldsa87 = "ML-DSA-87" in sig_text or "MLDSA87" in sig_text

    assets.append(
        CryptoAsset(
            name=ver_text or "OpenSSL",
            asset_type="library",
            primitive="tls/kem/dsa",
            location="system:openssl",
            quantum_safe=has_pqc_version and (has_x25519_mlkem768 or has_mlkem1024),
            hybrid=has_x25519_mlkem768,
            recommended_replacement=None if has_pqc_version else "OpenSSL >= 3.5.0",
        )
    )

    if has_pqc_version and (
        (profile == Profile.HYBRID and has_x25519_mlkem768 and has_mldsa65)
        or (profile == Profile.CNSA2 and has_mlkem1024 and has_mldsa87)
    ):
        findings.append(
            Finding(
                id="SYS-OPENSSL-PQC",
                title="System OpenSSL supports ML-KEM, ML-DSA, and hybrid TLS groups",
                category="system",
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                urgency=Urgency.COMPLIANT,
                target="system:openssl",
                algorithm="X25519MLKEM768,ML-KEM,ML-DSA",
                message=f"Detected {ver_text} with native ML-KEM and ML-DSA providers.",
                remediation="Keep OpenSSL patched and enable X25519MLKEM768 on TLS proxies.",
                metadata={
                    "version": ver_text,
                    "has_x25519mlkem768": has_x25519_mlkem768,
                    "has_mlkem1024": has_mlkem1024,
                    "has_mldsa65": has_mldsa65,
                    "has_mldsa87": has_mldsa87,
                },
            )
        )
    else:
        findings.append(
            Finding(
                id="SYS-OPENSSL-PQC",
                title="System OpenSSL lacks native ML-KEM and ML-DSA support",
                category="system",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HNDL_IMMEDIATE,
                target="system:openssl",
                algorithm="OpenSSL",
                message=(
                    f"Detected {ver_text or 'unknown OpenSSL'}. Native FIPS 203/204 "
                    "algorithms (X25519MLKEM768, ML-KEM-768/1024, ML-DSA-65/87) require OpenSSL 3.5+."
                ),
                remediation=_os_upgrade_hint("openssl", os_name),
                reference="NIST FIPS 203 / FIPS 204 / OpenSSL 3.5",
                metadata={
                    "version": ver_text,
                    "has_x25519mlkem768": has_x25519_mlkem768,
                    "has_mlkem1024": has_mlkem1024,
                    "has_mldsa65": has_mldsa65,
                    "has_mldsa87": has_mldsa87,
                },
            )
        )


def _audit_openssh(
    runner: CommandRunner,
    profile: Profile,
    os_name: str,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)
    ver_res = runner(["ssh", "-V"], 5.0)
    if ver_res is None:
        findings.append(
            Finding(
                id="SYS-OPENSSH-MISSING",
                title="OpenSSH client not found on PATH",
                category="system",
                severity=Severity.LOW,
                status=CheckStatus.SKIP,
                urgency=Urgency.HYGIENE,
                target="system:openssh",
                message="Could not locate the `ssh` client binary on PATH.",
                remediation=_os_upgrade_hint("openssh", os_name),
            )
        )
        return

    ver_text = ver_res.combined.splitlines()[0].strip() if ver_res.combined else ""
    ver_tuple = parse_semver(ver_text)
    kex_res = runner(["ssh", "-Q", "kex"], 5.0)
    key_res = runner(["ssh", "-Q", "key"], 5.0)
    cipher_res = runner(["ssh", "-Q", "cipher"], 5.0)

    kex_algos = (
        {line.strip() for line in kex_res.stdout.splitlines() if line.strip()}
        if kex_res and kex_res.returncode == 0
        else set()
    )
    key_algos = (
        {line.strip() for line in key_res.stdout.splitlines() if line.strip()}
        if key_res and key_res.returncode == 0
        else set()
    )
    cipher_algos = (
        {line.strip() for line in cipher_res.stdout.splitlines() if line.strip()}
        if cipher_res and cipher_res.returncode == 0
        else set()
    )

    has_mlkem_kex = "mlkem768x25519-sha256" in kex_algos
    has_sntrup_kex = any(k.startswith("sntrup761x25519-sha512") for k in kex_algos)
    has_aes256_gcm = "aes256-gcm@openssh.com" in cipher_algos
    has_pq_key = any("mldsa" in k.lower() for k in key_algos)

    assets.append(
        CryptoAsset(
            name=ver_text or "OpenSSH",
            asset_type="protocol",
            primitive="ssh-kex",
            location="system:openssh",
            quantum_safe=has_mlkem_kex or has_sntrup_kex,
            hybrid=has_mlkem_kex or has_sntrup_kex,
            recommended_replacement=None if has_mlkem_kex else "OpenSSH >= 10.0",
        )
    )

    if has_mlkem_kex and has_aes256_gcm:
        default_note = (
            "enabled by default"
            if version_at_least(ver_tuple, policy.min_openssh_default_kex)
            else "supported (pin `KexAlgorithms mlkem768x25519-sha256` in ~/.ssh/config or upgrade to 10.0+)"
        )
        findings.append(
            Finding(
                id="SYS-OPENSSH-KEX",
                title="OpenSSH supports hybrid mlkem768x25519-sha256 and AES-256-GCM",
                category="system",
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                urgency=Urgency.COMPLIANT,
                target="system:openssh",
                algorithm="mlkem768x25519-sha256,aes256-gcm@openssh.com",
                message=f"Detected {ver_text} with mlkem768x25519-sha256 {default_note}.",
                remediation="Ensure remote SSH servers also run OpenSSH 9.9+ so sessions do not fall back to classical KEX.",
                metadata={
                    "version": ver_text,
                    "has_mlkem768x25519": has_mlkem_kex,
                    "has_sntrup761x25519": has_sntrup_kex,
                    "has_aes256_gcm": has_aes256_gcm,
                    "has_pq_auth_keys": has_pq_key,
                },
            )
        )
    elif has_sntrup_kex and profile == Profile.HYBRID:
        findings.append(
            Finding(
                id="SYS-OPENSSH-KEX",
                title="OpenSSH supports legacy sntrup761 hybrid KEX but lacks NIST ML-KEM",
                category="system",
                severity=Severity.MEDIUM,
                status=CheckStatus.WARN,
                urgency=Urgency.TRANSITION_SOON,
                target="system:openssh",
                algorithm="sntrup761x25519-sha512",
                message=(
                    f"Detected {ver_text}. It supports sntrup761x25519-sha512, "
                    "but NIST-standardized mlkem768x25519-sha256 requires OpenSSH 9.9+ (default in 10.0+)."
                ),
                remediation=_os_upgrade_hint("openssh", os_name),
            )
        )
    else:
        findings.append(
            Finding(
                id="SYS-OPENSSH-KEX",
                title="OpenSSH lacks post-quantum hybrid key exchange",
                category="system",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HNDL_IMMEDIATE,
                target="system:openssh",
                algorithm="curve25519-sha256",
                message=(
                    f"Detected {ver_text or 'unknown OpenSSH'} without mlkem768x25519-sha256 "
                    "or sntrup761x25519-sha512 hybrid KEX."
                ),
                remediation=_os_upgrade_hint("openssh", os_name),
                reference="OpenSSH 10.0+ / FIPS 203",
            )
        )


def _audit_python_runtime(
    profile: Profile,
    findings: list[Finding],
    assets: list[CryptoAsset],
    *,
    openssl_version_str: str | None = None,
    has_tls13: bool | None = None,
) -> None:
    policy = get_policy(profile)
    py_openssl = (
        ssl.OPENSSL_VERSION if openssl_version_str is None else openssl_version_str
    )
    tls13_ok = (
        bool(getattr(ssl, "HAS_TLSv1_3", False)) if has_tls13 is None else has_tls13
    )
    ver_tuple = parse_semver(py_openssl)
    is_libressl = "libressl" in py_openssl.lower()
    pqc_tls = (
        (not is_libressl)
        and tls13_ok
        and version_at_least(ver_tuple, policy.min_openssl_pqc)
    )

    assets.append(
        CryptoAsset(
            name=f"Python {sys.version_info.major}.{sys.version_info.minor} ({py_openssl})",
            asset_type="library",
            primitive="tls",
            location="runtime:python",
            quantum_safe=pqc_tls,
            hybrid=pqc_tls,
            recommended_replacement=(
                None if pqc_tls else "Python linked with OpenSSL >= 3.5.0"
            ),
        )
    )

    if pqc_tls:
        findings.append(
            Finding(
                id="SYS-PYTHON-SSL",
                title="Python ssl module is linked against PQC-capable OpenSSL 3.5+",
                category="system",
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                urgency=Urgency.COMPLIANT,
                target="runtime:python",
                algorithm="X25519MLKEM768",
                message=f"Python ssl uses {py_openssl} with TLS 1.3 hybrid PQC key exchange.",
                remediation="Keep Python and OpenSSL builds updated.",
            )
        )
    else:
        findings.append(
            Finding(
                id="SYS-PYTHON-SSL",
                title="Python ssl module is linked against pre-PQC OpenSSL",
                category="system",
                severity=Severity.MEDIUM,
                status=CheckStatus.WARN,
                urgency=Urgency.HNDL_IMMEDIATE,
                target="runtime:python",
                algorithm="TLSv1.3-classical",
                message=(
                    f"Python ssl is linked against {py_openssl}; outbound Python HTTPS "
                    "clients cannot negotiate X25519MLKEM768 until Python links OpenSSL 3.5+."
                ),
                remediation=(
                    "Use a Python build linked with OpenSSL 3.5+ (or terminate outbound TLS "
                    "through a PQC-capable sidecar/proxy) and install `cryptography>=50.0.2` for application-layer ML-KEM/ML-DSA."
                ),
            )
        )

    try:
        crypto_pkg = importlib.import_module("cryptography")
        crypto_ver_str = str(getattr(crypto_pkg, "__version__", "0.0.0"))
        crypto_ver = parse_semver(crypto_ver_str)
        if version_at_least(crypto_ver, policy.min_python_cryptography):
            findings.append(
                Finding(
                    id="SYS-PYTHON-CRYPTOGRAPHY",
                    title="Python cryptography package supports native ML-KEM and ML-DSA",
                    category="system",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target="runtime:python:cryptography",
                    algorithm="ML-KEM-768,ML-KEM-1024,ML-DSA-65,ML-DSA-87",
                    message=f"Installed cryptography {crypto_ver_str} supports FIPS 203 and FIPS 204.",
                    remediation="None required.",
                )
            )
        else:
            findings.append(
                Finding(
                    id="SYS-PYTHON-CRYPTOGRAPHY",
                    title="Installed Python cryptography package lacks ML-KEM/ML-DSA",
                    category="system",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target="runtime:python:cryptography",
                    message=f"Installed cryptography {crypto_ver_str} is older than 50.0.2.",
                    remediation="Upgrade with `pip install 'cryptography>=50.0.2'` for native ML-KEM and ML-DSA.",
                )
            )
    except ModuleNotFoundError:
        pass


def _audit_optional_runtimes(
    runner: CommandRunner,
    profile: Profile,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)

    # Node.js
    node_probe = runner(
        [
            "node",
            "-e",
            "const c=require('node:crypto');console.log(JSON.stringify({node:process.versions.node,openssl:process.versions.openssl,kem:typeof c.encapsulate==='function'}))",
        ],
        5.0,
    )
    if node_probe and node_probe.returncode == 0:
        try:
            data = json.loads(node_probe.stdout.strip())
        except json.JSONDecodeError:
            data = {}
        node_ver_str = str(data.get("node", ""))
        node_ossl = str(data.get("openssl", ""))
        has_kem = bool(data.get("kem")) and version_at_least(
            parse_semver(node_ossl), policy.min_openssl_pqc
        )
        assets.append(
            CryptoAsset(
                name=f"Node.js {node_ver_str} (OpenSSL {node_ossl})",
                asset_type="library",
                primitive="tls/kem/dsa",
                location="runtime:node",
                quantum_safe=has_kem,
                hybrid=has_kem,
                recommended_replacement=(
                    None if has_kem else "Node.js >= 24.7 (OpenSSL 3.5+)"
                ),
            )
        )
        if has_kem:
            findings.append(
                Finding(
                    id="SYS-NODE-PQC",
                    title="Node.js runtime supports hybrid PQC TLS, ML-KEM, and ML-DSA",
                    category="system",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target="runtime:node",
                    algorithm="X25519MLKEM768,ML-KEM,ML-DSA",
                    message=f"Node.js {node_ver_str} (OpenSSL {node_ossl}) exposes native ML-KEM/ML-DSA and hybrid TLS.",
                    remediation="None required.",
                )
            )
        else:
            findings.append(
                Finding(
                    id="SYS-NODE-PQC",
                    title="Node.js runtime lacks native ML-KEM, ML-DSA, and OpenSSL 3.5+ hybrid TLS",
                    category="system",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARN,
                    urgency=Urgency.HNDL_IMMEDIATE,
                    target="runtime:node",
                    message=f"Detected Node.js {node_ver_str} (OpenSSL {node_ossl}). Native PQC requires Node.js 24.7+ with OpenSSL 3.5+.",
                    remediation="Upgrade Node.js to 24.7+ (or 26 LTS/Current) for built-in X25519MLKEM768, ML-KEM, and ML-DSA.",
                )
            )

    # Go
    go_res = runner(["go", "version"], 5.0)
    if go_res and go_res.returncode == 0:
        go_text = go_res.combined.strip()
        go_ver = parse_semver(go_text)
        go_ok = version_at_least(go_ver, policy.min_go_pqc)
        assets.append(
            CryptoAsset(
                name=go_text,
                asset_type="library",
                primitive="tls/kem",
                location="runtime:go",
                quantum_safe=go_ok,
                hybrid=go_ok,
                recommended_replacement=None if go_ok else "Go >= 1.24",
            )
        )
        findings.append(
            Finding(
                id="SYS-GO-PQC",
                title=(
                    "Go toolchain supports default X25519MLKEM768 TLS and crypto/mlkem"
                    if go_ok
                    else "Go toolchain predates built-in X25519MLKEM768 and crypto/mlkem"
                ),
                category="system",
                severity=Severity.INFO if go_ok else Severity.MEDIUM,
                status=CheckStatus.PASS if go_ok else CheckStatus.WARN,
                urgency=Urgency.COMPLIANT if go_ok else Urgency.HNDL_IMMEDIATE,
                target="runtime:go",
                algorithm="X25519MLKEM768" if go_ok else "X25519",
                message=f"Detected {go_text}.",
                remediation=(
                    "Ensure `GODEBUG` does not disable `tlsmlkem`."
                    if go_ok
                    else "Upgrade Go to 1.24+ to enable X25519MLKEM768 by default in `crypto/tls` and use `crypto/mlkem`."
                ),
            )
        )

    # Java
    java_res = runner(["java", "-version"], 5.0)
    if java_res and java_res.returncode == 0:
        first_line = (
            java_res.combined.splitlines()[0].strip() if java_res.combined else ""
        )
        j_match = _JAVA_VERSION_RE.search(first_line)
        major = int(j_match.group(1)) if j_match else 0
        java_ok = major >= 24
        findings.append(
            Finding(
                id="SYS-JAVA-PQC",
                title=(
                    "Java runtime supports JEP 496 ML-KEM and JEP 497 ML-DSA"
                    if java_ok
                    else "Java runtime predates built-in JEP 496/497 ML-KEM and ML-DSA"
                ),
                category="system",
                severity=Severity.INFO if java_ok else Severity.MEDIUM,
                status=CheckStatus.PASS if java_ok else CheckStatus.WARN,
                urgency=Urgency.COMPLIANT if java_ok else Urgency.TRANSITION_SOON,
                target="runtime:java",
                message=f"Detected {first_line or 'Java'}.",
                remediation=(
                    "Verify TLS providers enable hybrid ML-KEM groups."
                    if java_ok
                    else "Upgrade to JDK 24+ (or JDK 25 LTS) for built-in ML-KEM and ML-DSA JCA providers."
                ),
            )
        )

    # curl
    curl_res = runner(["curl", "--version"], 5.0)
    if curl_res and curl_res.returncode == 0:
        first_line = curl_res.stdout.splitlines()[0].strip() if curl_res.stdout else ""
        c_match = _CURL_OPENSSL_RE.search(first_line)
        curl_ossl = parse_semver(c_match.group(1)) if c_match else (0, 0, 0)
        curl_ok = version_at_least(curl_ossl, policy.min_openssl_pqc)
        if c_match:
            findings.append(
                Finding(
                    id="SYS-CURL-TLS",
                    title=(
                        "curl is linked against PQC-capable OpenSSL 3.5+"
                        if curl_ok
                        else "curl is linked against pre-PQC OpenSSL"
                    ),
                    category="system",
                    severity=Severity.INFO if curl_ok else Severity.LOW,
                    status=CheckStatus.PASS if curl_ok else CheckStatus.WARN,
                    urgency=Urgency.COMPLIANT if curl_ok else Urgency.HYGIENE,
                    target="system:curl",
                    message=f"Detected {first_line}.",
                    remediation=(
                        "None required."
                        if curl_ok
                        else "Upgrade curl/OpenSSL to 3.5+ if curl is used for automated probes or data transfers."
                    ),
                )
            )


def audit_system(
    profile: Profile = Profile.HYBRID,
    *,
    runner: CommandRunner | None = None,
    os_name: str | None = None,
    python_openssl: str | None = None,
    python_has_tls13: bool | None = None,
) -> tuple[list[Finding], list[CryptoAsset]]:
    """Audit local OS, OpenSSL, OpenSSH, and developer runtimes for PQC readiness."""
    active_runner = default_command_runner if runner is None else runner
    detected_os = platform.system() if os_name is None else os_name

    findings: list[Finding] = []
    assets: list[CryptoAsset] = []

    _audit_openssl(active_runner, profile, detected_os, findings, assets)
    _audit_openssh(active_runner, profile, detected_os, findings, assets)
    _audit_python_runtime(
        profile,
        findings,
        assets,
        openssl_version_str=python_openssl,
        has_tls13=python_has_tls13,
    )
    _audit_optional_runtimes(active_runner, profile, findings, assets)

    return findings, assets
