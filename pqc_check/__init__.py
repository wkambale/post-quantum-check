from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version

from pqc_check.auditors import (
    CommandResult,
    CommandRunner,
    TlsProber,
    TlsProbeResult,
    audit_system,
    audit_tls_endpoints,
)
from pqc_check.models import (
    AuditReport,
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
    redact_metadata,
    redact_sensitive_text,
)
from pqc_check.policy import (
    CNSA2_MILESTONES,
    CNSA2_POLICY,
    HYBRID_POLICY,
    AlgorithmAssessment,
    PolicySpec,
    assess_algorithm,
    get_policy,
    parse_semver,
    version_at_least,
)

try:
    __version__ = _package_version("pqc-check")
except PackageNotFoundError:
    __version__ = "0.1.0"

__all__ = [
    "CNSA2_MILESTONES",
    "CNSA2_POLICY",
    "HYBRID_POLICY",
    "AlgorithmAssessment",
    "AuditReport",
    "CheckStatus",
    "CommandResult",
    "CommandRunner",
    "CryptoAsset",
    "Finding",
    "PolicySpec",
    "Profile",
    "Severity",
    "TlsProbeResult",
    "TlsProber",
    "Urgency",
    "__version__",
    "assess_algorithm",
    "audit_system",
    "audit_tls_endpoints",
    "get_policy",
    "parse_semver",
    "redact_metadata",
    "redact_sensitive_text",
    "version_at_least",
]
