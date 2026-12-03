from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version

from pqc_check.audit import run_audit
from pqc_check.auditors import (
    CommandResult,
    CommandRunner,
    SshHostProber,
    SshHostProbeResult,
    TlsProber,
    TlsProbeResult,
    audit_ssh,
    audit_system,
    audit_tls_endpoints,
    scan_codebase,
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
from pqc_check.reporters import (
    REPORT_FORMATS,
    render_cyclonedx,
    render_json,
    render_markdown,
    render_report,
    render_sarif,
    render_terminal,
)
from pqc_check.ssh_keygen import (
    HARDENED_SSH_CONFIG_BLOCK,
    HARDENED_SSHD_DROPIN,
    SshKeygenPlan,
    apply_ssh_keygen_plan,
    build_ssh_keygen_plan,
    render_ssh_keygen_plan,
)

try:
    __version__ = _package_version("pqc-check")
except PackageNotFoundError:
    __version__ = "0.1.0"

__all__ = [
    "CNSA2_MILESTONES",
    "CNSA2_POLICY",
    "HARDENED_SSHD_DROPIN",
    "HARDENED_SSH_CONFIG_BLOCK",
    "HYBRID_POLICY",
    "REPORT_FORMATS",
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
    "SshHostProbeResult",
    "SshHostProber",
    "SshKeygenPlan",
    "TlsProbeResult",
    "TlsProber",
    "Urgency",
    "__version__",
    "apply_ssh_keygen_plan",
    "assess_algorithm",
    "audit_ssh",
    "audit_system",
    "audit_tls_endpoints",
    "build_ssh_keygen_plan",
    "get_policy",
    "parse_semver",
    "redact_metadata",
    "redact_sensitive_text",
    "render_cyclonedx",
    "render_json",
    "render_markdown",
    "render_report",
    "render_sarif",
    "render_ssh_keygen_plan",
    "render_terminal",
    "run_audit",
    "scan_codebase",
    "version_at_least",
]
