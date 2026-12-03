from __future__ import annotations

import fnmatch
import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from post_quantum_check.models import (
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
)
from post_quantum_check.policy import get_policy, parse_semver, version_at_least

_MAX_SCAN_FILE_BYTES = 512 * 1024  # 512 KiB per file
DEFAULT_MAX_SCAN_FILES = 5000
_ALLOWED_HIDDEN_DIRS = frozenset({".github"})
_BROAD_POSIX_PATHS = frozenset(
    {
        "/users",
        "/home",
        "/system",
        "/usr",
        "/var",
        "/private/var",
        "/etc",
        "/private/etc",
        "/opt",
        "/applications",
        "/library",
    }
)
_BROAD_WIN_PATHS = frozenset(
    {
        "c:/windows",
        "c:/users",
        "c:/program files",
        "c:/program files (x86)",
    }
)
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        "site",
        "target",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "coverage",
        "htmlcov",
        "site-packages",
        "dist-packages",
        "vendor",
        "third_party",
        "Pods",
        "Library",
        "Applications",
        "DerivedData",
        "out",
        "obj",
        "bower_components",
        "Carthage",
    }
)
_CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".java",
        ".kt",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".conf",
        ".cfg",
        ".cnf",
        ".ini",
        ".yaml",
        ".yml",
        ".tf",
        ".hcl",
        ".toml",
    }
)
_CONFIG_FILENAMES = frozenset(
    {
        "Dockerfile",
        "Caddyfile",
        "nginx.conf",
        "haproxy.cfg",
        "openssl.cnf",
    }
)
_IGNORE_MARKER = "post-quantum-check: ignore"


@dataclass(frozen=True)
class _PatternRule:
    rule_id: str
    title: str
    algorithm: str
    primitive: str
    severity: Severity
    status: CheckStatus
    urgency: Urgency
    quantum_safe: bool
    hybrid: bool
    pattern: re.Pattern[str]
    message: str
    remediation: str
    recommended_replacement: str | None = None


_PATTERN_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        rule_id="CODE-LEGACY-HASH",
        title="Weak legacy hash algorithm (MD5 or SHA-1)",
        algorithm="MD5/SHA-1",
        primitive="hash",
        severity=Severity.CRITICAL,
        status=CheckStatus.FAIL,
        urgency=Urgency.HNDL_IMMEDIATE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:hashlib\.(?:md5|sha1)\b|createHash\(\s*["'](?:md5|sha1|sha-1)["']|crypto/(?:md5|sha1)\b|MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-1|SHA1)["'])""",
            re.IGNORECASE,
        ),
        message="Detected weak hash algorithm (MD5 or SHA-1).",
        remediation="Replace with SHA-256 (hybrid) or SHA-384/SHA-512 (CNSA 2.0).",
        recommended_replacement="SHA-384 / SHA-512",
    ),
    _PatternRule(
        rule_id="CODE-BROKEN-CIPHER",
        title="Broken symmetric cipher or ECB mode detected",
        algorithm="DES/3DES/RC4/ECB",
        primitive="symmetric",
        severity=Severity.CRITICAL,
        status=CheckStatus.FAIL,
        urgency=Urgency.HNDL_IMMEDIATE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:\b(?:TripleDES|3DES|RC4|ARC4|DES-EDE3|des-ede3|rc4|aes-128-ecb|aes-256-ecb)\b|modes\.ECB\b|AES/ECB/)""",
            re.IGNORECASE,
        ),
        message="Detected cryptographically broken cipher or unauthenticated ECB mode.",
        remediation="Migrate immediately to authenticated AES-256-GCM.",
        recommended_replacement="AES-256-GCM",
    ),
    _PatternRule(
        rule_id="CODE-WEAK-SYMMETRIC",
        title="128-bit AES or non-AEAD CBC symmetric cipher detected",
        algorithm="AES-128/CBC",
        primitive="symmetric",
        severity=Severity.MEDIUM,
        status=CheckStatus.WARN,
        urgency=Urgency.HYGIENE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:\b(?:aes-128-gcm|aes-128-cbc|aes-256-cbc|aes-192-cbc|AES_128_GCM)\b|modes\.CBC\b|AES/CBC/)""",
            re.IGNORECASE,
        ),
        message="Detected AES-128 or unauthenticated CBC cipher mode.",
        remediation="Upgrade symmetric encryption to AES-256-GCM with random 96-bit nonces and AAD.",
        recommended_replacement="AES-256-GCM",
    ),
    _PatternRule(
        rule_id="CODE-LEGACY-TLS",
        title="Deprecated TLS 1.0 or TLS 1.1 configuration detected",
        algorithm="TLSv1.0/1.1",
        primitive="tls",
        severity=Severity.CRITICAL,
        status=CheckStatus.FAIL,
        urgency=Urgency.HNDL_IMMEDIATE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:\bTLSv1(?:_0|_1|\.0|\.1)\b|ssl_protocols[^;\n]*\bTLSv1(?:\.1)?\b(?!\.2|\.3)|PROTOCOL_TLSv1(?:_1)?\b)""",
        ),
        message="Detected legacy TLS 1.0 or TLS 1.1 protocol reference.",
        remediation="Enforce TLS 1.2 minimum (prefer TLS 1.3) and enable hybrid X25519MLKEM768.",
        recommended_replacement="TLSv1.3 + X25519MLKEM768",
    ),
    _PatternRule(
        rule_id="CODE-RSA-USAGE",
        title="Quantum-vulnerable RSA key generation or encryption detected",
        algorithm="RSA",
        primitive="asymmetric-kem/sig",
        severity=Severity.HIGH,
        status=CheckStatus.FAIL,
        urgency=Urgency.HNDL_IMMEDIATE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:rsa\.generate_private_key\b|generateKeyPairSync\(\s*["']rsa["']|rsa\.GenerateKey\b|KeyPairGenerator\.getInstance\(\s*["']RSA["']|RSA_PKCS1_PADDING\b|padding\.PKCS1v15\b)""",
        ),
        message="Detected RSA cryptographic primitive vulnerable to Shor's algorithm.",
        remediation=(
            "Migrate key encapsulation/encryption to ML-KEM-768/1024 + AES-256-GCM "
            "and digital signatures to ML-DSA-65/87 (add `# post-quantum-check: ignore` if mandated by an external legacy gateway)."
        ),
        recommended_replacement="ML-KEM-768/1024 + ML-DSA-65/87",
    ),
    _PatternRule(
        rule_id="CODE-CLASSICAL-ECDH",
        title="Classical-only ECDH/X25519 key agreement detected",
        algorithm="ECDH/X25519",
        primitive="kem",
        severity=Severity.HIGH,
        status=CheckStatus.WARN,
        urgency=Urgency.HNDL_IMMEDIATE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:\bec\.ECDH\b|X25519PrivateKey\.generate\b|crypto\.createECDH\b|ecdh\.X25519\b)""",
        ),
        message="Detected classical elliptic-curve key agreement without hybrid ML-KEM.",
        remediation="Combine X25519 with ML-KEM-768 (X25519MLKEM768) or ML-KEM-1024 to eliminate HNDL exposure.",
        recommended_replacement="X25519MLKEM768 / ML-KEM-1024",
    ),
    _PatternRule(
        rule_id="CODE-CLASSICAL-SIGNATURE",
        title="Classical-only ECDSA or Ed25519 signing detected",
        algorithm="ECDSA/Ed25519",
        primitive="signature",
        severity=Severity.MEDIUM,
        status=CheckStatus.WARN,
        urgency=Urgency.TRANSITION_SOON,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:\bec\.ECDSA\b|Ed25519PrivateKey\.generate\b|ecdsa\.Sign\b|ed25519\.Sign\b)""",
        ),
        message="Detected classical digital signature algorithm (ECDSA or Ed25519).",
        remediation="Plan migration to NIST FIPS 204 ML-DSA-65 (hybrid profile) or ML-DSA-87 (CNSA 2.0).",
        recommended_replacement="ML-DSA-65 / ML-DSA-87",
    ),
    _PatternRule(
        rule_id="INFRA-TLS-CURVES-CLASSICAL",
        title="Proxy TLS curve list omits hybrid post-quantum X25519MLKEM768",
        algorithm="TLS-curves",
        primitive="tls-kex",
        severity=Severity.HIGH,
        status=CheckStatus.FAIL,
        urgency=Urgency.HNDL_IMMEDIATE,
        quantum_safe=False,
        hybrid=False,
        pattern=re.compile(
            r"""(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+Curves|ecdh_curves)\s+(?![^\n;]*(?:MLKEM|mlkem))[^\n;]+""",
        ),
        message="Explicit TLS curve configuration omits X25519MLKEM768 / SecP384r1MLKEM1024.",
        remediation="Prepend `X25519MLKEM768` (or `SecP384r1MLKEM1024` for CNSA 2.0) to the proxy TLS group list.",
        recommended_replacement="X25519MLKEM768:X25519:prime256v1",
    ),
    _PatternRule(
        rule_id="CODE-PQC-READY",
        title="Post-quantum or AES-256-GCM primitive detected",
        algorithm="ML-KEM/ML-DSA/AES-256-GCM",
        primitive="pqc",
        severity=Severity.INFO,
        status=CheckStatus.PASS,
        urgency=Urgency.COMPLIANT,
        quantum_safe=True,
        hybrid=True,
        pattern=re.compile(
            r"""(?:\bX25519MLKEM768\b|\bSecP384r1MLKEM1024\b|\bML-KEM-(?:768|1024)\b|\bMLKEM(?:768|1024)\b|\bML-DSA-(?:65|87)\b|\bMLDSA(?:65|87)\b|\bml-kem-(?:768|1024)\b|\bml-dsa-(?:65|87)\b|\bmlkem768x25519-sha256\b|\bAESGCM\b|\baes-256-gcm\b)""",
        ),
        message="Detected NIST PQC (ML-KEM/ML-DSA/X25519MLKEM768) or AES-256-GCM usage.",
        remediation="None required.",
        recommended_replacement=None,
    ),
)

_PY_CRYPTO_DEP_RE = re.compile(
    r"""cryptography\s*(?:>=|==|~=|<=)?\s*(\d+\.\d+(?:\.\d+)?)""", re.IGNORECASE
)
_PY_LEGACY_CRYPTO_RE = re.compile(
    r"""^\s*(pycrypto(?:dome|domex)?)\b""", re.IGNORECASE | re.MULTILINE
)
_GO_MOD_VER_RE = re.compile(r"""^go\s+(\d+\.\d+(?:\.\d+)?)\s*$""", re.MULTILINE)
_DOCKER_FROM_RE = re.compile(r"""^FROM\s+([^\s]+)""", re.MULTILINE | re.IGNORECASE)
_POM_BC_RE = re.compile(
    r"""<artifactId>\s*(bcprov-jdk18on|bcpkix-jdk18on|bcprov-jdk15on)\s*</artifactId>.*?<version>\s*(\d+\.\d+(?:\.\d+)?)\s*</version>""",
    re.DOTALL | re.IGNORECASE,
)


def _load_ignore_patterns(root: Path) -> list[str]:
    ignore_file = root / ".pqcignore"
    if not ignore_file.exists() or not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for line in ignore_file.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                patterns.append(stripped)
    except OSError:
        return []
    return patterns


def _is_ignored(rel_posix: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        cleaned = pattern.rstrip("/")
        if (
            fnmatch.fnmatch(rel_posix, cleaned)
            or fnmatch.fnmatch(rel_posix, f"{cleaned}/*")
            or rel_posix.startswith(f"{cleaned}/")
        ):
            return True
    return False


def _audit_pyproject(
    file_path: Path,
    rel: str,
    profile: Profile,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)
    try:
        data = tomllib.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return
    project = data.get("project")
    if not isinstance(project, dict):
        return
    all_deps: list[str] = []
    deps = project.get("dependencies")
    if isinstance(deps, list):
        all_deps.extend(str(d) for d in deps)
    opt = project.get("optional-dependencies")
    if isinstance(opt, dict):
        for group_deps in opt.values():
            if isinstance(group_deps, list):
                all_deps.extend(str(d) for d in group_deps)

    for dep in all_deps:
        match = _PY_CRYPTO_DEP_RE.search(dep)
        if not match:
            continue
        ver = parse_semver(match.group(1))
        ok = version_at_least(ver, policy.min_python_cryptography)
        assets.append(
            CryptoAsset(
                name=dep.strip(),
                asset_type="library",
                primitive="python-crypto",
                location=rel,
                quantum_safe=ok,
                recommended_replacement=None if ok else "cryptography>=50.0.2",
            )
        )
        findings.append(
            Finding(
                id="DEP-PYTHON-CRYPTOGRAPHY",
                title=(
                    "Python cryptography dependency supports native ML-KEM and ML-DSA"
                    if ok
                    else "Python cryptography dependency predates native ML-KEM/ML-DSA"
                ),
                category="dependency",
                severity=Severity.INFO if ok else Severity.MEDIUM,
                status=CheckStatus.PASS if ok else CheckStatus.WARN,
                urgency=Urgency.COMPLIANT if ok else Urgency.TRANSITION_SOON,
                target=rel,
                location=rel,
                algorithm=dep.strip(),
                message=f"Found `{dep.strip()}` in {rel}.",
                remediation=(
                    "None required."
                    if ok
                    else "Upgrade to `cryptography>=50.0.2` for native FIPS 203 ML-KEM and FIPS 204 ML-DSA."
                ),
            )
        )
        break


def _audit_package_json(
    file_path: Path,
    rel: str,
    profile: Profile,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(data, dict):
        return

    engines = data.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        node_spec = engines["node"]
        node_ver = parse_semver(node_spec)
        if node_ver != (0, 0, 0) and not version_at_least(
            node_ver, policy.min_node_pqc
        ):
            findings.append(
                Finding(
                    id="DEP-NODE-ENGINE",
                    title="package.json Node.js engine floor predates native PQC",
                    category="dependency",
                    severity=Severity.LOW,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=rel,
                    location=rel,
                    algorithm=f"node {node_spec}",
                    message=f"{rel} specifies engines.node `{node_spec}`; native ML-KEM/ML-DSA require Node 24.7+.",
                    remediation="Ensure production containers run Node.js 24.7+ (or 26) and gate PQC features with runtime checks.",
                )
            )

    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for legacy_pkg in ("node-forge", "crypto-js", "jsencrypt"):
            if legacy_pkg in deps:
                assets.append(
                    CryptoAsset(
                        name=f"{legacy_pkg}@{deps[legacy_pkg]}",
                        asset_type="library",
                        primitive="js-crypto",
                        location=rel,
                        quantum_safe=False,
                        recommended_replacement="Node.js built-in node:crypto (Node 24.7+)",
                    )
                )
                findings.append(
                    Finding(
                        id="DEP-JS-LEGACY-CRYPTO",
                        title=f"Legacy JavaScript crypto package `{legacy_pkg}` detected",
                        category="dependency",
                        severity=Severity.MEDIUM,
                        status=CheckStatus.WARN,
                        urgency=Urgency.TRANSITION_SOON,
                        target=rel,
                        location=rel,
                        algorithm=legacy_pkg,
                        message=f"{rel} depends on `{legacy_pkg}`, which lacks FIPS 203/204 PQC algorithms.",
                        remediation="Migrate to Node.js native `node:crypto` (AES-256-GCM, ML-KEM, ML-DSA on Node 24.7+).",
                    )
                )


def _audit_go_mod(
    file_path: Path,
    rel: str,
    profile: Profile,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    match = _GO_MOD_VER_RE.search(text)
    if not match:
        return
    ver = parse_semver(match.group(1))
    ok = version_at_least(ver, policy.min_go_pqc)
    assets.append(
        CryptoAsset(
            name=f"go {match.group(1)}",
            asset_type="library",
            primitive="go-tls/kem",
            location=rel,
            quantum_safe=ok,
            hybrid=ok,
            recommended_replacement=None if ok else "go 1.24+",
        )
    )
    findings.append(
        Finding(
            id="DEP-GO-VERSION",
            title=(
                "go.mod targets Go 1.24+ with default X25519MLKEM768 TLS"
                if ok
                else "go.mod targets Go < 1.24 without built-in X25519MLKEM768"
            ),
            category="dependency",
            severity=Severity.INFO if ok else Severity.MEDIUM,
            status=CheckStatus.PASS if ok else CheckStatus.WARN,
            urgency=Urgency.COMPLIANT if ok else Urgency.HNDL_IMMEDIATE,
            target=rel,
            location=rel,
            algorithm=f"go {match.group(1)}",
            message=f"{rel} declares `go {match.group(1)}`.",
            remediation=(
                "None required."
                if ok
                else "Upgrade go.mod toolchain to Go 1.24+ for built-in `crypto/mlkem` and default X25519MLKEM768 TLS."
            ),
        )
    )


def _audit_requirements_txt(
    file_path: Path,
    rel: str,
    profile: Profile,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    policy = get_policy(profile)
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return

    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        match = _PY_CRYPTO_DEP_RE.search(stripped)
        if match:
            ver = parse_semver(match.group(1))
            ok = version_at_least(ver, policy.min_python_cryptography)
            assets.append(
                CryptoAsset(
                    name=stripped,
                    asset_type="library",
                    primitive="python-crypto",
                    location=rel,
                    quantum_safe=ok,
                    recommended_replacement=None if ok else "cryptography>=50.0.2",
                )
            )
            findings.append(
                Finding(
                    id="DEP-PYTHON-CRYPTOGRAPHY",
                    title=(
                        "Python cryptography dependency supports native ML-KEM and ML-DSA"
                        if ok
                        else "Python cryptography dependency predates native ML-KEM/ML-DSA"
                    ),
                    category="dependency",
                    severity=Severity.INFO if ok else Severity.MEDIUM,
                    status=CheckStatus.PASS if ok else CheckStatus.WARN,
                    urgency=Urgency.COMPLIANT if ok else Urgency.TRANSITION_SOON,
                    target=rel,
                    location=rel,
                    algorithm=stripped,
                    message=f"Found `{stripped}` in {rel}.",
                    remediation=(
                        "None required."
                        if ok
                        else "Upgrade to `cryptography>=50.0.2` for native FIPS 203 ML-KEM and FIPS 204 ML-DSA."
                    ),
                )
            )
            continue

        legacy = _PY_LEGACY_CRYPTO_RE.search(stripped)
        if legacy:
            pkg = legacy.group(1)
            assets.append(
                CryptoAsset(
                    name=stripped,
                    asset_type="library",
                    primitive="python-crypto",
                    location=rel,
                    quantum_safe=False,
                    recommended_replacement="cryptography>=50.0.2",
                )
            )
            findings.append(
                Finding(
                    id="DEP-PYTHON-LEGACY-CRYPTO",
                    title=f"Legacy Python crypto dependency `{pkg}` detected",
                    category="dependency",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=rel,
                    location=rel,
                    algorithm=pkg,
                    message=f"{rel} lists `{stripped}`, which lacks native FIPS 203/204 PQC primitives.",
                    remediation="Migrate to `cryptography>=50.0.2` for AES-256-GCM, ML-KEM, and ML-DSA.",
                )
            )


def _audit_cargo_toml(
    file_path: Path,
    rel: str,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    try:
        data = tomllib.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return
    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        return

    for crate in ("ml-kem", "ml-dsa", "aws-lc-rs"):
        if crate in deps:
            assets.append(
                CryptoAsset(
                    name=crate,
                    asset_type="library",
                    primitive="rust-pqc",
                    location=rel,
                    quantum_safe=True,
                    hybrid=crate == "aws-lc-rs",
                )
            )
            findings.append(
                Finding(
                    id="DEP-RUST-PQC",
                    title=f"Rust PQC-capable crate `{crate}` detected",
                    category="dependency",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=rel,
                    location=rel,
                    algorithm=crate,
                    message=f"{rel} includes `{crate}` for post-quantum cryptography.",
                    remediation="None required.",
                )
            )

    if "rustls" in deps:
        raw_spec = deps["rustls"]
        ver_str = (
            raw_spec
            if isinstance(raw_spec, str)
            else str(raw_spec.get("version", "")) if isinstance(raw_spec, dict) else ""
        )
        ver = parse_semver(ver_str)
        if ver != (0, 0, 0):
            ok = version_at_least(ver, (0, 23, 20))
            assets.append(
                CryptoAsset(
                    name=f"rustls {ver_str}",
                    asset_type="library",
                    primitive="rust-tls",
                    location=rel,
                    quantum_safe=ok,
                    hybrid=ok,
                    recommended_replacement=(
                        None if ok else "rustls>=0.23.20 (aws-lc-rs)"
                    ),
                )
            )
            findings.append(
                Finding(
                    id="DEP-RUST-RUSTLS",
                    title=(
                        "rustls version supports default X25519MLKEM768 hybrid TLS"
                        if ok
                        else "rustls version predates default X25519MLKEM768 hybrid TLS"
                    ),
                    category="dependency",
                    severity=Severity.INFO if ok else Severity.MEDIUM,
                    status=CheckStatus.PASS if ok else CheckStatus.WARN,
                    urgency=Urgency.COMPLIANT if ok else Urgency.HNDL_IMMEDIATE,
                    target=rel,
                    location=rel,
                    algorithm=f"rustls {ver_str}",
                    message=f"{rel} declares `rustls` `{ver_str}`.",
                    remediation=(
                        "None required."
                        if ok
                        else "Upgrade to `rustls>=0.23.20` with the default `aws-lc-rs` crypto provider."
                    ),
                )
            )


def _audit_pom_xml(
    file_path: Path,
    rel: str,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for match in _POM_BC_RE.finditer(text):
        artifact = match.group(1)
        ver_str = match.group(2)
        ver = parse_semver(ver_str)
        ok = artifact.lower() != "bcprov-jdk15on" and version_at_least(ver, (1, 79, 0))
        assets.append(
            CryptoAsset(
                name=f"{artifact}:{ver_str}",
                asset_type="library",
                primitive="java-crypto",
                location=rel,
                quantum_safe=ok,
                recommended_replacement=None if ok else "bcprov-jdk18on>=1.79",
            )
        )
        findings.append(
            Finding(
                id="DEP-JAVA-BOUNCYCASTLE",
                title=(
                    f"Bouncy Castle `{artifact}:{ver_str}` supports finalized FIPS 203/204"
                    if ok
                    else f"Bouncy Castle `{artifact}:{ver_str}` predates finalized FIPS 203/204"
                ),
                category="dependency",
                severity=Severity.INFO if ok else Severity.MEDIUM,
                status=CheckStatus.PASS if ok else CheckStatus.WARN,
                urgency=Urgency.COMPLIANT if ok else Urgency.TRANSITION_SOON,
                target=rel,
                location=rel,
                algorithm=f"{artifact}:{ver_str}",
                message=f"{rel} declares `{artifact}` version `{ver_str}`.",
                remediation=(
                    "None required."
                    if ok
                    else "Upgrade to `bcprov-jdk18on` 1.79+ (or JDK 24+ native ML-KEM and ML-DSA JCA providers)."
                ),
            )
        )


def _audit_dockerfile(
    file_path: Path,
    rel: str,
    findings: list[Finding],
) -> None:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for match in _DOCKER_FROM_RE.finditer(text):
        image = match.group(1).lower()
        if any(
            legacy in image
            for legacy in (
                "node:18",
                "node:20",
                "node:22",
                "golang:1.21",
                "golang:1.22",
                "golang:1.23",
                "ubuntu:20.04",
                "ubuntu:22.04",
                "debian:bullseye",
                "alpine:3.18",
                "alpine:3.19",
                "alpine:3.20",
            )
        ):
            findings.append(
                Finding(
                    id="INFRA-DOCKER-PRE-PQC-BASE",
                    title=f"Dockerfile base image `{match.group(1)}` predates OpenSSL 3.5+ / PQC runtimes",
                    category="dependency",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=rel,
                    location=rel,
                    algorithm=match.group(1),
                    message=f"Base image `{match.group(1)}` typically ships pre-PQC OpenSSL/runtime toolchains.",
                    remediation="Upgrade base image to a PQC-capable release (Node 24.7+/26, Go 1.24+, Alpine 3.22+, Ubuntu 25.10+/26.04+).",
                )
            )


def _scan_text_file(
    file_path: Path,
    rel: str,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    try:
        if file_path.stat().st_size > _MAX_SCAN_FILE_BYTES:
            return
        raw = file_path.read_bytes()
    except OSError:
        return
    if b"\x00" in raw[:4096]:
        return  # Skip binary files
    text = raw.decode("utf-8", errors="replace")

    seen_rules_in_file: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if _IGNORE_MARKER in line:
            continue
        for rule in _PATTERN_RULES:
            if rule.rule_id in seen_rules_in_file:
                continue
            if rule.pattern.search(line):
                seen_rules_in_file.add(rule.rule_id)
                loc = f"{rel}:{lineno}"
                assets.append(
                    CryptoAsset(
                        name=rule.algorithm,
                        asset_type="algorithm",
                        primitive=rule.primitive,
                        location=loc,
                        quantum_safe=rule.quantum_safe,
                        hybrid=rule.hybrid,
                        recommended_replacement=rule.recommended_replacement,
                    )
                )
                findings.append(
                    Finding(
                        id=rule.rule_id,
                        title=rule.title,
                        category="codebase",
                        severity=rule.severity,
                        status=rule.status,
                        urgency=rule.urgency,
                        target=rel,
                        location=loc,
                        algorithm=rule.algorithm,
                        message=rule.message,
                        remediation=rule.remediation,
                    )
                )


def is_broad_system_path(root_path: Path | str) -> bool:
    """Return True if path resolves to filesystem root, user home, or a broad OS dir."""
    try:
        resolved = Path(root_path).resolve()
    except OSError:
        return False
    if resolved.parent == resolved:
        return True
    try:
        if resolved == Path.home().resolve():
            return True
    except (OSError, RuntimeError):
        pass
    normalized = resolved.as_posix().rstrip("/").lower()
    return normalized in _BROAD_POSIX_PATHS or normalized in _BROAD_WIN_PATHS


def _is_venv_dir(dir_path: Path) -> bool:
    try:
        return (dir_path / "pyvenv.cfg").is_file()
    except OSError:
        return False


def _should_skip_dir(dir_path: Path, name: str) -> bool:
    if name in _SKIP_DIRS:
        return True
    if name.startswith(".") and name not in _ALLOWED_HIDDEN_DIRS:
        return True
    return _is_venv_dir(dir_path)


def _is_scannable_file(name: str) -> bool:
    if (
        name
        in (
            "pyproject.toml",
            "package.json",
            "go.mod",
            "Cargo.toml",
            "pom.xml",
            "Dockerfile",
        )
        or name.startswith("Dockerfile.")
        or (name.startswith("requirements") and name.endswith(".txt"))
        or name in _CONFIG_FILENAMES
    ):
        return True
    return Path(name).suffix.lower() in _CODE_EXTENSIONS


def scan_codebase(
    root_path: Path | str,
    profile: Profile = Profile.HYBRID,
    *,
    allow_broad_scan: bool = False,
    max_files: int = DEFAULT_MAX_SCAN_FILES,
) -> tuple[list[Finding], list[CryptoAsset]]:
    """Statically scan a repository or directory for cryptographic usage and build a CBOM."""
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    if root.is_dir() and not allow_broad_scan and is_broad_system_path(root):
        raise ValueError(
            f"Refusing to recursively scan broad home or system directory '{root}'. "
            "Pass a specific project directory (for example, ./my-app), or pass "
            "--allow-broad-scan to override."
        )

    findings: list[Finding] = []
    assets: list[CryptoAsset] = []
    ignore_patterns = _load_ignore_patterns(root if root.is_dir() else root.parent)
    skipped_unreadable = 0
    limit_reached = False

    if root.is_file():
        files_to_scan = [(root, root.name)]
    else:
        files_to_scan = []

        def _on_walk_error(_exc: OSError) -> None:
            nonlocal skipped_unreadable
            skipped_unreadable += 1

        for dirpath, dirnames, filenames in os.walk(
            root, followlinks=False, onerror=_on_walk_error
        ):
            if limit_reached:
                dirnames[:] = []
                break
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                candidate = Path(dirpath) / d
                try:
                    if candidate.is_symlink():
                        continue
                except OSError:
                    skipped_unreadable += 1
                    continue
                if _should_skip_dir(candidate, d):
                    continue
                rel_dir = candidate.relative_to(root).as_posix()
                if _is_ignored(rel_dir, ignore_patterns):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if not _is_scannable_file(fname):
                    continue
                full = Path(dirpath) / fname
                try:
                    if full.is_symlink():
                        continue
                except OSError:
                    skipped_unreadable += 1
                    continue
                rel_posix = full.relative_to(root).as_posix()
                if _is_ignored(rel_posix, ignore_patterns):
                    continue
                if max_files > 0 and len(files_to_scan) >= max_files:
                    limit_reached = True
                    dirnames[:] = []
                    break
                files_to_scan.append((full, rel_posix))

    for file_path, rel in files_to_scan:
        name = file_path.name
        if name == "pyproject.toml":
            _audit_pyproject(file_path, rel, profile, findings, assets)
        elif name.startswith("requirements") and name.endswith(".txt"):
            _audit_requirements_txt(file_path, rel, profile, findings, assets)
        elif name == "package.json":
            _audit_package_json(file_path, rel, profile, findings, assets)
        elif name == "go.mod":
            _audit_go_mod(file_path, rel, profile, findings, assets)
        elif name == "Cargo.toml":
            _audit_cargo_toml(file_path, rel, findings, assets)
        elif name == "pom.xml":
            _audit_pom_xml(file_path, rel, findings, assets)
        elif name == "Dockerfile" or name.startswith("Dockerfile."):
            _audit_dockerfile(file_path, rel, findings)

        if file_path.suffix.lower() in _CODE_EXTENSIONS or name in _CONFIG_FILENAMES:
            _scan_text_file(file_path, rel, findings, assets)

    target_label = root.name or str(root)
    if skipped_unreadable > 0:
        findings.append(
            Finding(
                id="SCAN-SKIPPED-UNREADABLE",
                title="Skipped unreadable paths due to filesystem permissions",
                category="codebase",
                severity=Severity.INFO,
                status=CheckStatus.SKIP,
                urgency=Urgency.HYGIENE,
                target=target_label,
                message=(
                    f"Skipped {skipped_unreadable} unreadable path(s) under '{root}' "
                    "without requiring elevated privileges."
                ),
                remediation="No action required; do not run post-quantum-check with sudo.",
            )
        )
    if limit_reached:
        findings.append(
            Finding(
                id="SCAN-FILE-LIMIT-REACHED",
                title="Codebase scan reached maximum file limit",
                category="codebase",
                severity=Severity.INFO,
                status=CheckStatus.SKIP,
                urgency=Urgency.HYGIENE,
                target=target_label,
                message=(
                    f"Stopped after scanning {max_files} source and manifest files "
                    f"under '{root}'."
                ),
                remediation=(
                    "Target a narrower project directory, exclude generated folders in "
                    ".pqcignore, or raise --max-files."
                ),
            )
        )

    return findings, assets
