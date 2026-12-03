from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version

from post_quantum_check.audit import run_audit
from post_quantum_check.auditors import (
    DEFAULT_MAX_SCAN_FILES,
    CommandResult,
    CommandRunner,
    SshHostProber,
    SshHostProbeResult,
    TlsProber,
    TlsProbeResult,
    audit_ssh,
    audit_system,
    audit_tls_endpoints,
    is_broad_system_path,
    scan_codebase,
)
from post_quantum_check.models import (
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
from post_quantum_check.policy import (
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
from post_quantum_check.reporters import (
    REPORT_FORMATS,
    render_cyclonedx,
    render_json,
    render_markdown,
    render_report,
    render_sarif,
    render_terminal,
)
from post_quantum_check.ssh_keygen import (
    HARDENED_SSH_CONFIG_BLOCK,
    HARDENED_SSHD_DROPIN,
    SshKeygenPlan,
    apply_ssh_keygen_plan,
    build_ssh_keygen_plan,
    render_ssh_keygen_plan,
)

try:
    __version__ = _package_version("post-quantum-check")
except PackageNotFoundError:
    __version__ = "0.1.1"

__all__ = [
    "CNSA2_MILESTONES",
    "CNSA2_POLICY",
    "DEFAULT_MAX_SCAN_FILES",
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
    "is_broad_system_path",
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
