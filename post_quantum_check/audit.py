from __future__ import annotations

from collections.abc import Callable, Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version
from pathlib import Path

from post_quantum_check.auditors.codebase import (
    DEFAULT_MAX_SCAN_FILES,
    is_broad_system_path,
    scan_codebase,
)
from post_quantum_check.auditors.ssh import SshHostProber, audit_ssh
from post_quantum_check.auditors.system import CommandRunner, audit_system
from post_quantum_check.auditors.tls import TlsProber, audit_tls_endpoints
from post_quantum_check.models import (
    AuditReport,
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
)


def _tool_version() -> str:
    try:
        return _package_version("post-quantum-check")
    except PackageNotFoundError:
        return "0.1.1"


def run_audit(
    *,
    path: Path | str | None = None,
    hosts: Sequence[str] = (),
    profile: Profile = Profile.HYBRID,
    include_system: bool = True,
    include_ssh: bool = True,
    include_scan: bool = True,
    allow_broad_scan: bool = False,
    max_files: int = DEFAULT_MAX_SCAN_FILES,
    ssh_dir: Path | None = None,
    ssh_host: str | None = None,
    ssh_port: int = 22,
    tls_timeout: float = 8.0,
    ca_file: str | None = None,
    runner: CommandRunner | None = None,
    tls_prober: TlsProber | None = None,
    ssh_prober: SshHostProber | None = None,
    on_step: Callable[[str], None] | None = None,
    tool_version: str | None = None,
) -> AuditReport:
    """Run an aggregated multi-layer PQC readiness audit across system, SSH, TLS, and code."""
    findings: list[Finding] = []
    assets: list[CryptoAsset] = []

    run_scan = include_scan and path is not None
    total_steps = (
        int(include_system) + int(include_ssh) + int(bool(hosts)) + int(run_scan)
    )
    step = 0

    def _emit_step(label: str) -> None:
        nonlocal step
        step += 1
        if on_step is not None:
            on_step(f"[{step}/{max(1, total_steps)}] {label}")

    if include_system:
        _emit_step("Auditing local system and runtimes...")
        sys_findings, sys_assets = audit_system(profile=profile, runner=runner)
        findings.extend(sys_findings)
        assets.extend(sys_assets)

    if include_ssh:
        ssh_label = (
            f"Auditing SSH keys and remote host ({ssh_host}:{ssh_port})..."
            if ssh_host
            else "Auditing local SSH keys and configuration..."
        )
        _emit_step(ssh_label)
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
        host_preview = ", ".join(hosts[:3]) + (
            f" (+{len(hosts) - 3} more)" if len(hosts) > 3 else ""
        )
        _emit_step(f"Probing live TLS endpoints ({host_preview})...")
        tls_findings, tls_assets = audit_tls_endpoints(
            hosts,
            profile=profile,
            timeout=tls_timeout,
            ca_file=ca_file,
            prober=tls_prober,
        )
        findings.extend(tls_findings)
        assets.extend(tls_assets)

    if run_scan and path is not None:
        resolved = Path(path).resolve()
        if (
            resolved.is_dir()
            and not allow_broad_scan
            and is_broad_system_path(resolved)
        ):
            _emit_step(
                f"Skipping codebase scan (broad directory '{resolved}'; pass a project path or --allow-broad-scan)"
            )
            findings.append(
                Finding(
                    id="SCAN-SKIPPED-BROAD-PATH",
                    title="Skipped recursive codebase scan of home or system directory",
                    category="codebase",
                    severity=Severity.INFO,
                    status=CheckStatus.SKIP,
                    urgency=Urgency.HYGIENE,
                    target=str(resolved),
                    message=(
                        f"Skipped recursive scan of broad directory '{resolved}' so the "
                        "audit stays fast and targeted. System, SSH, and TLS checks still ran."
                    ),
                    remediation=(
                        "Run inside a project directory, pass a specific path "
                        "(e.g. `post-quantum-check audit ./my-project`), or pass --allow-broad-scan."
                    ),
                )
            )
        else:
            _emit_step(f"Scanning codebase ({resolved})...")
            scan_findings, scan_assets = scan_codebase(
                resolved,
                profile=profile,
                allow_broad_scan=allow_broad_scan,
                max_files=max_files,
            )
            findings.extend(scan_findings)
            assets.extend(scan_assets)

    return AuditReport(
        tool_version=tool_version or _tool_version(),
        profile=profile,
        findings=findings,
        assets=assets,
    )
