from __future__ import annotations

from collections.abc import Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version
from pathlib import Path

from post_quantum_check.auditors.codebase import scan_codebase
from post_quantum_check.auditors.ssh import SshHostProber, audit_ssh
from post_quantum_check.auditors.system import CommandRunner, audit_system
from post_quantum_check.auditors.tls import TlsProber, audit_tls_endpoints
from post_quantum_check.models import AuditReport, CryptoAsset, Finding, Profile


def _tool_version() -> str:
    try:
        return _package_version("post-quantum-check")
    except PackageNotFoundError:
        return "0.1.0"


def run_audit(
    *,
    path: Path | str | None = None,
    hosts: Sequence[str] = (),
    profile: Profile = Profile.HYBRID,
    include_system: bool = True,
    include_ssh: bool = True,
    include_scan: bool = True,
    ssh_dir: Path | None = None,
    ssh_host: str | None = None,
    ssh_port: int = 22,
    tls_timeout: float = 8.0,
    ca_file: str | None = None,
    runner: CommandRunner | None = None,
    tls_prober: TlsProber | None = None,
    ssh_prober: SshHostProber | None = None,
    tool_version: str | None = None,
) -> AuditReport:
    """Run an aggregated multi-layer PQC readiness audit across system, SSH, TLS, and code."""
    findings: list[Finding] = []
    assets: list[CryptoAsset] = []

    if include_system:
        sys_findings, sys_assets = audit_system(profile=profile, runner=runner)
        findings.extend(sys_findings)
        assets.extend(sys_assets)

    if include_ssh:
        ssh_findings, ssh_assets = audit_ssh(
            profile=profile,
            ssh_dir=ssh_dir,
            host=ssh_host,
            port=ssh_port,
            runner=runner,
            host_prober=ssh_prober,
        )
        findings.extend(ssh_findings)
        assets.extend(ssh_assets)

    if hosts:
        tls_findings, tls_assets = audit_tls_endpoints(
            hosts,
            profile=profile,
            timeout=tls_timeout,
            ca_file=ca_file,
            prober=tls_prober,
        )
        findings.extend(tls_findings)
        assets.extend(tls_assets)

    if include_scan and path is not None:
        scan_findings, scan_assets = scan_codebase(path, profile=profile)
        findings.extend(scan_findings)
        assets.extend(scan_assets)

    return AuditReport(
        tool_version=tool_version or _tool_version(),
        profile=profile,
        findings=findings,
        assets=assets,
    )
