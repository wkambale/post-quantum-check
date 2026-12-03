from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from post_quantum_check import __version__
from post_quantum_check.audit import run_audit
from post_quantum_check.auditors.codebase import DEFAULT_MAX_SCAN_FILES, scan_codebase
from post_quantum_check.auditors.ssh import audit_ssh
from post_quantum_check.auditors.system import audit_system
from post_quantum_check.auditors.tls import audit_tls_endpoints
from post_quantum_check.models import AuditReport, Profile, Severity
from post_quantum_check.policy import CNSA2_MILESTONES, get_policy
from post_quantum_check.reporters import REPORT_FORMATS, render_report
from post_quantum_check.ssh_keygen import (
    apply_ssh_keygen_plan,
    build_ssh_keygen_plan,
    render_ssh_keygen_plan,
)


def _add_report_arguments(
    subparser: argparse.ArgumentParser,
    *,
    default_format: str = "terminal",
) -> None:
    subparser.add_argument(
        "--profile",
        choices=[p.value for p in Profile],
        default=Profile.HYBRID.value,
        help="Target policy profile (default: hybrid)",
    )
    subparser.add_argument(
        "--format",
        choices=list(REPORT_FORMATS),
        default=default_format,
        help=f"Output format (default: {default_format})",
    )
    subparser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write the rendered report (default: stdout)",
    )
    subparser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output",
    )
    subparser.add_argument(
        "--verbose",
        action="store_true",
        help="Show all individual findings and file locations in terminal output",
    )
    subparser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress live progress messages on stderr",
    )
    subparser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with status 1 if any non-passing finding meets this severity",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="post-quantum-check",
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
    _add_report_arguments(system_cmd)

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
    _add_report_arguments(tls_cmd)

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
    _add_report_arguments(ssh_cmd)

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
        default="post-quantum-check",
        help="Key comment (default: post-quantum-check)",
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
        "--allow-broad-scan",
        action="store_true",
        help="Allow recursively scanning home or broad system directories",
    )
    scan_cmd.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_SCAN_FILES,
        help=f"Maximum source and manifest files to scan (default: {DEFAULT_MAX_SCAN_FILES})",
    )
    _add_report_arguments(scan_cmd)

    audit_cmd = subparsers.add_parser(
        "audit",
        help="Run a combined PQC readiness audit across system, SSH, codebase, and optional TLS hosts",
    )
    audit_cmd.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or file path to scan (default: .)",
    )
    audit_cmd.add_argument(
        "--hosts",
        nargs="*",
        default=[],
        help="Optional TLS hostnames to probe (e.g. --hosts api.example.com auth.example.com)",
    )
    audit_cmd.add_argument(
        "--ssh-dir",
        default=None,
        help="Optional custom SSH directory (default: ~/.ssh)",
    )
    audit_cmd.add_argument(
        "--ssh-host",
        default=None,
        help="Optional remote SSH host to inspect advertised KEX and ciphers",
    )
    audit_cmd.add_argument(
        "--ssh-port",
        type=int,
        default=22,
        help="Remote SSH port (default: 22)",
    )
    audit_cmd.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="TLS handshake timeout in seconds (default: 8.0)",
    )
    audit_cmd.add_argument(
        "--ca-file",
        default=None,
        help="Optional custom PEM CA bundle for internal TLS endpoints",
    )
    audit_cmd.add_argument(
        "--skip-system",
        action="store_true",
        help="Skip local system and runtime tool audits",
    )
    audit_cmd.add_argument(
        "--skip-ssh",
        action="store_true",
        help="Skip local and remote SSH audits",
    )
    audit_cmd.add_argument(
        "--skip-scan",
        action="store_true",
        help="Skip static codebase and manifest scanning",
    )
    audit_cmd.add_argument(
        "--allow-broad-scan",
        action="store_true",
        help="Allow recursively scanning home or broad system directories",
    )
    audit_cmd.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_SCAN_FILES,
        help=f"Maximum source and manifest files to scan (default: {DEFAULT_MAX_SCAN_FILES})",
    )
    _add_report_arguments(audit_cmd)

    return parser


def _render_policy_text(profile: Profile) -> str:
    spec = get_policy(profile)
    lines = [
        f"post-quantum-check {__version__} policy: {spec.profile.value}",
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
        "tool": "post-quantum-check",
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


def _use_color(no_color_flag: bool, output_path: str | None) -> bool:
    if no_color_flag or output_path is not None:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def _make_progress_logger(
    *, quiet: bool, fmt: str, output_path: str | None
) -> Callable[[str], None] | None:
    if quiet:
        return None
    stderr_tty = bool(getattr(sys.stderr, "isatty", lambda: False)())
    if not stderr_tty and output_path is None and fmt not in ("terminal", "text"):
        return None

    def _log(msg: str) -> None:
        sys.stderr.write(f"{msg}\n")
        sys.stderr.flush()

    return _log


def _emit_report(
    report: AuditReport,
    *,
    fmt: str,
    output_path: str | None,
    no_color: bool,
    verbose: bool = False,
) -> None:
    rendered = render_report(
        report,
        fmt,
        color=_use_color(no_color, output_path),
        verbose=verbose,
    )
    if output_path:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered + "\n", encoding="utf-8")
    else:
        sys.stdout.write(rendered + "\n")


def _emit_done(
    progress: Callable[[str], None] | None,
    started_at: float,
    output_path: str | None,
) -> None:
    if progress is None:
        return
    elapsed = time.monotonic() - started_at
    if output_path:
        progress(f"Done in {elapsed:.1f}s (report written to {output_path}).")
    else:
        progress(f"Done in {elapsed:.1f}s.\n")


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
        progress = _make_progress_logger(
            quiet=args.quiet, fmt=args.format, output_path=args.output
        )
        started = time.monotonic()
        if progress:
            progress("Auditing local system and runtimes...")
        findings, assets = audit_system(profile=profile)
        report = AuditReport(
            tool_version=__version__,
            profile=profile,
            findings=findings,
            assets=assets,
        )
        _emit_done(progress, started, args.output)
        _emit_report(
            report,
            fmt=args.format,
            output_path=args.output,
            no_color=args.no_color,
            verbose=args.verbose,
        )
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    if args.command == "tls":
        profile = Profile(args.profile)
        progress = _make_progress_logger(
            quiet=args.quiet, fmt=args.format, output_path=args.output
        )
        started = time.monotonic()
        if progress:
            progress(f"Probing {len(args.hosts)} live TLS endpoint(s)...")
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
        _emit_done(progress, started, args.output)
        _emit_report(
            report,
            fmt=args.format,
            output_path=args.output,
            no_color=args.no_color,
            verbose=args.verbose,
        )
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    if args.command == "ssh":
        profile = Profile(args.profile)
        progress = _make_progress_logger(
            quiet=args.quiet, fmt=args.format, output_path=args.output
        )
        started = time.monotonic()
        if progress:
            progress("Auditing SSH keys and configuration...")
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
        _emit_done(progress, started, args.output)
        _emit_report(
            report,
            fmt=args.format,
            output_path=args.output,
            no_color=args.no_color,
            verbose=args.verbose,
        )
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
        if args.max_files < 1:
            sys.stderr.write("Error: --max-files must be a positive integer.\n")
            return 2
        profile = Profile(args.profile)
        progress = _make_progress_logger(
            quiet=args.quiet, fmt=args.format, output_path=args.output
        )
        started = time.monotonic()
        if progress:
            progress(f"Scanning codebase ({Path(args.path).resolve()})...")
        try:
            findings, assets = scan_codebase(
                args.path,
                profile=profile,
                allow_broad_scan=args.allow_broad_scan,
                max_files=args.max_files,
            )
        except (FileNotFoundError, ValueError) as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        report = AuditReport(
            tool_version=__version__,
            profile=profile,
            findings=findings,
            assets=assets,
        )
        _emit_done(progress, started, args.output)
        _emit_report(
            report,
            fmt=args.format,
            output_path=args.output,
            no_color=args.no_color,
            verbose=args.verbose,
        )
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    if args.command == "audit":
        if args.max_files < 1:
            sys.stderr.write("Error: --max-files must be a positive integer.\n")
            return 2
        profile = Profile(args.profile)
        progress = _make_progress_logger(
            quiet=args.quiet, fmt=args.format, output_path=args.output
        )
        started = time.monotonic()
        try:
            report = run_audit(
                path=args.path,
                hosts=args.hosts,
                profile=profile,
                include_system=not args.skip_system,
                include_ssh=not args.skip_ssh,
                include_scan=not args.skip_scan,
                allow_broad_scan=args.allow_broad_scan,
                max_files=args.max_files,
                ssh_dir=Path(args.ssh_dir) if args.ssh_dir else None,
                ssh_host=args.ssh_host,
                ssh_port=args.ssh_port,
                tls_timeout=args.timeout,
                ca_file=args.ca_file,
                on_step=progress,
                tool_version=__version__,
            )
        except (FileNotFoundError, ValueError) as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        _emit_done(progress, started, args.output)
        _emit_report(
            report,
            fmt=args.format,
            output_path=args.output,
            no_color=args.no_color,
            verbose=args.verbose,
        )
        fail_on = Severity(args.fail_on) if args.fail_on else None
        return evaluate_exit_code(report, fail_on)
    return 2
