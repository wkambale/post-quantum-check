from __future__ import annotations

import re
from dataclasses import dataclass

from post_quantum_check.models import Profile, Severity, Urgency

_SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class PolicySpec:
    """Cryptographic policy baseline for a PQC transition profile."""

    profile: Profile
    description: str
    min_tls_version: str
    preferred_tls_groups: tuple[str, ...]
    accepted_tls_groups: tuple[str, ...]
    preferred_kem: str
    accepted_kems: tuple[str, ...]
    preferred_dsa: str
    accepted_dsas: tuple[str, ...]
    preferred_symmetric: tuple[str, ...]
    preferred_hashes: tuple[str, ...]
    preferred_ssh_kex: tuple[str, ...]
    preferred_ssh_ciphers: tuple[str, ...]
    min_openssl_pqc: tuple[int, int, int] = (3, 5, 0)
    min_openssh_kex: tuple[int, int, int] = (9, 9, 0)
    min_openssh_default_kex: tuple[int, int, int] = (10, 0, 0)
    min_openssh_pq_auth: tuple[int, int, int] = (10, 4, 0)
    min_node_pqc: tuple[int, int, int] = (24, 7, 0)
    min_go_pqc: tuple[int, int, int] = (1, 24, 0)
    min_python_cryptography: tuple[int, int, int] = (50, 0, 2)


HYBRID_POLICY = PolicySpec(
    profile=Profile.HYBRID,
    description=(
        "Hybrid post-quantum transition baseline prioritizing X25519+ML-KEM-768 "
        "for zero-breakage HNDL protection alongside ML-DSA-65/87 and AES-256-GCM."
    ),
    min_tls_version="TLSv1.2",
    preferred_tls_groups=("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"),
    accepted_tls_groups=(
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "X448MLKEM1024",
        "MLKEM768",
        "MLKEM1024",
    ),
    preferred_kem="ML-KEM-768",
    accepted_kems=("ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"),
    preferred_dsa="ML-DSA-65",
    accepted_dsas=("ML-DSA-65", "ML-DSA-87"),
    preferred_symmetric=("AES-256-GCM", "CHACHA20-POLY1305"),
    preferred_hashes=("SHA-256", "SHA-384", "SHA-512"),
    preferred_ssh_kex=(
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    ),
    preferred_ssh_ciphers=(
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    ),
)

CNSA2_POLICY = PolicySpec(
    profile=Profile.CNSA2,
    description=(
        "NSA CNSA 2.0 high-assurance baseline requiring TLS 1.3, ML-KEM-1024, "
        "ML-DSA-87, AES-256-GCM, and SHA-384/SHA-512."
    ),
    min_tls_version="TLSv1.3",
    preferred_tls_groups=("SecP384r1MLKEM1024", "X448MLKEM1024", "MLKEM1024"),
    accepted_tls_groups=("SecP384r1MLKEM1024", "X448MLKEM1024", "MLKEM1024"),
    preferred_kem="ML-KEM-1024",
    accepted_kems=("ML-KEM-1024", "SecP384r1MLKEM1024"),
    preferred_dsa="ML-DSA-87",
    accepted_dsas=("ML-DSA-87",),
    preferred_symmetric=("AES-256-GCM",),
    preferred_hashes=("SHA-384", "SHA-512"),
    preferred_ssh_kex=("mlkem768x25519-sha256", "mlkem768nistp256-sha256"),
    preferred_ssh_ciphers=("aes256-gcm@openssh.com",),
)

CNSA2_MILESTONES: tuple[tuple[str, str], ...] = (
    ("2027-01-01", "New NSS acquisitions must support CNSA 2.0 algorithms"),
    (
        "2030-12-31",
        "Software/firmware signing and networking gear exclusively CNSA 2.0",
    ),
    ("2031-12-31", "Core NSS environments exclusively CNSA 2.0 compliant"),
    (
        "2033-12-31",
        "Browsers, OSes, cloud services, and legacy apps exclusively CNSA 2.0",
    ),
)


def get_policy(profile: Profile | str = Profile.HYBRID) -> PolicySpec:
    """Resolve a ``Profile`` enum or string name into its ``PolicySpec``."""
    resolved = profile if isinstance(profile, Profile) else Profile(profile.lower())
    return CNSA2_POLICY if resolved == Profile.CNSA2 else HYBRID_POLICY


def parse_semver(version_text: str) -> tuple[int, int, int]:
    """Extract the first ``(major, minor, patch)`` version tuple from arbitrary text."""
    match = _SEMVER_RE.search(version_text)
    if not match:
        return (0, 0, 0)
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)) if match.group(3) is not None else 0,
    )


def version_at_least(
    actual: tuple[int, int, int], minimum: tuple[int, int, int]
) -> bool:
    """Return True if ``actual`` semantic version is greater than or equal to ``minimum``."""
    return actual >= minimum


@dataclass(frozen=True)
class AlgorithmAssessment:
    """Policy assessment for a named cryptographic algorithm."""

    quantum_safe: bool
    hybrid: bool
    severity: Severity
    urgency: Urgency
    recommendation: str


def assess_algorithm(
    algorithm: str, *, profile: Profile = Profile.HYBRID
) -> AlgorithmAssessment:
    """Assess an algorithm name against the active PQC policy profile."""
    norm = algorithm.strip().upper().replace("_", "-")
    policy = get_policy(profile)

    if any(
        token in norm
        for token in (
            "X25519MLKEM768",
            "MLKEM768X25519",
            "SECP256R1MLKEM768",
            "SECP384R1MLKEM1024",
            "X448MLKEM1024",
            "SNTRUP761X25519",
            "MLDSA44-ED25519",
        )
    ):
        if profile == Profile.CNSA2 and "1024" not in norm and "87" not in norm:
            return AlgorithmAssessment(
                quantum_safe=True,
                hybrid=True,
                severity=Severity.LOW,
                urgency=Urgency.TRANSITION_SOON,
                recommendation="Upgrade hybrid parameter set to CNSA 2.0 256-bit level (ML-KEM-1024 / ML-DSA-87).",
            )
        return AlgorithmAssessment(
            quantum_safe=True,
            hybrid=True,
            severity=Severity.INFO,
            urgency=Urgency.COMPLIANT,
            recommendation="Hybrid post-quantum algorithm meets the active transition policy.",
        )

    if any(
        token in norm for token in ("ML-KEM-1024", "MLKEM1024", "ML-DSA-87", "MLDSA87")
    ):
        return AlgorithmAssessment(
            quantum_safe=True,
            hybrid=False,
            severity=Severity.INFO,
            urgency=Urgency.COMPLIANT,
            recommendation="Algorithm meets both Hybrid and CNSA 2.0 standards.",
        )

    if any(
        token in norm for token in ("ML-KEM-768", "MLKEM768", "ML-DSA-65", "MLDSA65")
    ):
        if profile == Profile.CNSA2:
            return AlgorithmAssessment(
                quantum_safe=True,
                hybrid=False,
                severity=Severity.LOW,
                urgency=Urgency.TRANSITION_SOON,
                recommendation=f"CNSA 2.0 prefers {policy.preferred_kem} and {policy.preferred_dsa}.",
            )
        return AlgorithmAssessment(
            quantum_safe=True,
            hybrid=False,
            severity=Severity.INFO,
            urgency=Urgency.COMPLIANT,
            recommendation="NIST FIPS 203/204 algorithm meets the active hybrid policy.",
        )

    if "AES-256-GCM" in norm or "AES256-GCM" in norm or "TLS-AES-256-GCM" in norm:
        return AlgorithmAssessment(
            quantum_safe=True,
            hybrid=False,
            severity=Severity.INFO,
            urgency=Urgency.COMPLIANT,
            recommendation="AES-256-GCM provides 128-bit post-quantum symmetric security.",
        )

    if any(
        token in norm
        for token in (
            "MD5",
            "SHA-1",
            "SHA1",
            "RC4",
            "3DES",
            "DES",
            "DSA-1024",
            "RSA-1024",
        )
    ):
        return AlgorithmAssessment(
            quantum_safe=False,
            hybrid=False,
            severity=Severity.CRITICAL,
            urgency=Urgency.HNDL_IMMEDIATE,
            recommendation="Immediately replace broken legacy primitive with AES-256-GCM, SHA-256/384, and ML-KEM/ML-DSA.",
        )

    if any(token in norm for token in ("AES-128", "AES128", "CBC")):
        return AlgorithmAssessment(
            quantum_safe=False,
            hybrid=False,
            severity=Severity.MEDIUM,
            urgency=Urgency.HYGIENE,
            recommendation="Upgrade symmetric encryption to AES-256-GCM for authenticated 256-bit quantum-resistant security.",
        )

    if any(token in norm for token in ("RSA", "ECDH", "X25519", "DH", "DIFFIE")):
        return AlgorithmAssessment(
            quantum_safe=False,
            hybrid=False,
            severity=Severity.HIGH,
            urgency=Urgency.HNDL_IMMEDIATE,
            recommendation=f"Adopt hybrid X25519+ML-KEM ({policy.preferred_tls_groups[0]}) to eliminate harvest-now, decrypt-later exposure.",
        )

    if any(token in norm for token in ("ECDSA", "ED25519", "DSA")):
        return AlgorithmAssessment(
            quantum_safe=False,
            hybrid=False,
            severity=Severity.MEDIUM,
            urgency=Urgency.TRANSITION_SOON,
            recommendation=f"Plan migration from classical signatures to {policy.preferred_dsa} (FIPS 204).",
        )

    return AlgorithmAssessment(
        quantum_safe=False,
        hybrid=False,
        severity=Severity.LOW,
        urgency=Urgency.HYGIENE,
        recommendation="Review algorithm against NIST FIPS 203/204 and AES-256-GCM requirements.",
    )
