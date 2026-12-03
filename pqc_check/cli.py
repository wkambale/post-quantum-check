from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pqc_check import __version__
from pqc_check.auditors.codebase import scan_codebase
from pqc_check.auditors.ssh import audit_ssh
from pqc_check.auditors.system import audit_system
from pqc_check.auditors.tls import audit_tls_endpoints
from pqc_check.models import AuditReport, Profile, Severity
from pqc_check.policy import CNSA2_MILESTONES, get_policy
from pqc_check.ssh_keygen import (
    apply_ssh_keygen_plan,
    build_ssh_keygen_plan,
    render_ssh_keygen_plan,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-check",
        description=(
            "Post-Quantum Check: readiness auditor, CBOM generator, and hybrid "
            "migration toolkit for ML-KEM, ML-DSA, AES-256-GCM, and X25519MLKEM768."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command")

    policy_cmd = subparsers.add_parser(
        "policy",
        help="Display active PQC migration baseline and NSA CNSA 2.0 milestones",
    )
    policy_cmd.add_argument(
        "--profile",
        choices=[p.value for p in Profile],
        default=Profile.HYBRID.value,
        help="Target policy profile (default: hybrid)",
    )
    policy_cmd.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    system_cmd = subparsers.add_parser(
        "system",
        help="Audit local OpenSSL, OpenSSH, and developer runtimes for PQC readiness",
    )
    system_cmd.add_argument(
        "--profile",
        choices=[p.value for p in Profile],
        default=Profile.HYBRID.value,
        help="Target policy profile (default: hybrid)",
    )
    system_cmd.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    system_cmd.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with status 1 if any non-passing finding meets this severity",
    )

    tls_cmd = subparsers.add_parser(
        "tls",
        help="Audit live TLS endpoints for TLS 1.3, hybrid X25519MLKEM768, and AES-256-GCM",
    )
    tls_cmd.add_argument(
        "hosts",
        nargs="+",
        help="Target hostnames (e.g. api.example.com, example.com:8443, https://example.com)",
    )
    tls_cmd.add_argument(
        "--profile",
        choices=[p.value for p in Profile],
        default=Profile.HYBRID.value,
        help="Target policy profile (default: hybrid)",
    )
    tls_cmd.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    tls_cmd.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Handshake timeout in seconds (default: 8.0)",
    )
    tls_cmd.add_argument(
        "--ca-file",
        default=None,
        help="Optional custom PEM CA bundle for internal or private PKI endpoints",
    )
    tls_cmd.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with status 1 if any non-passing finding meets this severity",
    )

    ssh_cmd = subparsers.add_parser(
        "ssh",
        help="Audit local ~/.ssh keys, SSH config, and optional remote SSH host KEX",
    )
    ssh_cmd.add_argument(
        "--ssh-dir",
        default=None,
        help="Optional custom SSH directory (default: ~/.ssh)",
    )
    ssh_cmd.add_argument(
        "--host",
        default=None,
        help="Optional remote SSH host to inspect advertised KEX and ciphers",
    )
    ssh_cmd.add_argument(
        "--port",
        type=int,
        default=22,
        help="Remote SSH port (default: 22)",
    )
    ssh_cmd.add_argument(
        "--profile",
        choices=[p.value for p in Profile],
        default=Profile.HYBRID.value,
        help="Target policy profile (default: hybrid)",
    )
    ssh_cmd.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    ssh_cmd.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with status 1 if any non-passing finding meets this severity",
    )

    keygen_cmd = subparsers.add_parser(
        "ssh-keygen",
        help="Generate cross-OS modern/hybrid SSH key plan (dry-run by default; --apply to execute)",
    )
    keygen_cmd.add_argument(
        "--mode",
        choices=["auto", "hybrid", "ed25519"],
        default="auto",
        help="Key type selection strategy (default: auto)",
    )
    keygen_cmd.add_argument(
        "--output",
        default=None,
        help="Target private key output path (default: ~/.ssh/id_mldsa44_ed25519 or id_ed25519_pqc)",
    )
    keygen_cmd.add_argument(
        "--comment",
        default="pqc-check",
        help="Key comment (default: pqc-check)",
    )
    keygen_cmd.add_argument(
        "--apply",
        action="store_true",
        help="Actually invoke ssh-keygen to create the key (default is dry-run)",
    )
    keygen_cmd.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing key path when --apply is set",
    )

    scan_cmd = subparsers.add_parser(
        "scan",
        help="Statically scan source code, infra configs, and dependencies for PQC readiness and CBOM",
    )
    scan_cmd.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or file path to scan (default: .)",
    )
    scan_cmd.add_argument(
        "--profile",
        choices=[p.value for p in Profile],
        default=Profile.HYBRID.value,
        help="Target policy profile (default: hybrid)",
    )
    scan_cmd.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with status 1 if any non-passing finding meets this severity",
    )

    return parser


def _render_policy_text(profile: Profile) -> str:
    spec = get_policy(profile)
    lines = [
        f"pqc-check {__version__} policy: {spec.profile.value}",
        spec.description,
        "",
        f"Minimum TLS version : {spec.min_tls_version}",
        f"Preferred TLS groups: {', '.join(spec.preferred_tls_groups)}",
        f"Preferred KEM       : {spec.preferred_kem}",
        f"Preferred DSA       : {spec.preferred_dsa}",
        f"Preferred symmetric : {', '.join(spec.preferred_symmetric)}",
        f"Preferred SSH KEX   : {', '.join(spec.preferred_ssh_kex)}",
        "",
        "NSA CNSA 2.0 milestones:",
    ]
    for date_str, desc in CNSA2_MILESTONES:
        lines.append(f"  - {date_str}: {desc}")
    return "\n".join(lines)


def _policy_to_dict(profile: Profile) -> dict[str, object]:
    spec = get_policy(profile)
    return {
        "tool": "pqc-check",
        "tool_version": __version__,
        "profile": spec.profile.value,
        "description": spec.description,
        "min_tls_version": spec.min_tls_version,
        "preferred_tls_groups": list(spec.preferred_tls_groups),
        "preferred_kem": spec.preferred_kem,
        "preferred_dsa": spec.preferred_dsa,
        "preferred_symmetric": list(spec.preferred_symmetric),
        "preferred_ssh_kex": list(spec.preferred_ssh_kex),
        "milestones": [{"date": d, "milestone": m} for d, m in CNSA2_MILESTONES],
    }


def evaluate_exit_code(report: AuditReport, fail_on: Severity | None) -> int:
    if fail_on is not None and report.has_failures(fail_on):
        return 1
    return 0


def _render_report_text(report: AuditReport) -> str:
    summary = report.summary()
    lines = [
        f"pqc-check {report.tool_version} ({report.profile.value} profile) | readiness score: {summary['readiness_score']}/100",
        "",
    ]
    for finding in report.findings:
        tag = (
            f"[{finding.status.value.upper():4s}][{finding.severity.value.upper():8s}]"
        )
        lines.append(f"{tag} {finding.id} {finding.title} ({finding.target})")
        lines.append(f"  {finding.message}")
        if finding.status.value in ("warn", "fail"):
            lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "policy":
        profile = Profile(args.profile)
        if args.format == "json":
            sys.stdout.write(json.dumps(_policy_to_dict(profile), indent=2) + "\n")
        else:
            sys.stdout.write(_render_policy_text(profile) + "\n")
        return 0
    if args.command == "system":
        profile = Profile(args.profile)
        findings, assets = audit_system(profile=profile)
        report = AuditReport(
            tool_version=__version__,
            profile=profile,
            findings=findings,
            assets=assets,
        )
        if args.format == "json":
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(_render_report_text(report) + "\n")
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    if args.command == "tls":
        profile = Profile(args.profile)
        findings, assets = audit_tls_endpoints(
            args.hosts,
            profile=profile,
            timeout=args.timeout,
            ca_file=args.ca_file,
        )
        report = AuditReport(
            tool_version=__version__,
            profile=profile,
            findings=findings,
            assets=assets,
        )
        if args.format == "json":
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(_render_report_text(report) + "\n")
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    if args.command == "ssh":
        profile = Profile(args.profile)
        findings, assets = audit_ssh(
            profile=profile,
            ssh_dir=Path(args.ssh_dir) if args.ssh_dir else None,
            host=args.host,
            port=args.port,
        )
        report = AuditReport(
            tool_version=__version__,
            profile=profile,
            findings=findings,
            assets=assets,
        )
        if args.format == "json":
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(_render_report_text(report) + "\n")
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    if args.command == "ssh-keygen":
        plan = build_ssh_keygen_plan(
            mode=args.mode,
            key_path=Path(args.output) if args.output else None,
            comment=args.comment,
        )
        if args.apply:
            created = apply_ssh_keygen_plan(plan, force=args.force)
            sys.stdout.write(f"Created SSH keypair at {created} and {created}.pub\n")
            return 0
        sys.stdout.write(render_ssh_keygen_plan(plan) + "\n")
        return 0
    if args.command == "scan":
        profile = Profile(args.profile)
        findings, assets = scan_codebase(args.path, profile=profile)
        report = AuditReport(
            tool_version=__version__,
            profile=profile,
            findings=findings,
            assets=assets,
        )
        if args.format == "json":
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(_render_report_text(report) + "\n")
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    return 2
