from __future__ import annotations

from post_quantum_check.models import (
    AuditReport,
    CheckStatus,
    Finding,
    Severity,
    Urgency,
)

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_GREEN = "\033[32m"
_ANSI_YELLOW = "\033[33m"
_ANSI_RED = "\033[31m"
_ANSI_CYAN = "\033[36m"

_STATUS_COLOR: dict[CheckStatus, str] = {
    CheckStatus.PASS: _ANSI_GREEN,
    CheckStatus.WARN: _ANSI_YELLOW,
    CheckStatus.FAIL: _ANSI_RED,
    CheckStatus.SKIP: _ANSI_DIM,
}

_SEVERITY_COLOR: dict[Severity, str] = {
    Severity.INFO: _ANSI_CYAN,
    Severity.LOW: _ANSI_DIM,
    Severity.MEDIUM: _ANSI_YELLOW,
    Severity.HIGH: _ANSI_RED,
    Severity.CRITICAL: _ANSI_BOLD + _ANSI_RED,
}


def _style(text: str, code: str, *, color: bool) -> str:
    if not color or not code:
        return text
    return f"{code}{text}{_ANSI_RESET}"


def _format_finding(finding: Finding, *, color: bool) -> list[str]:
    status_tag = _style(
        f"[{finding.status.value.upper():4s}]",
        _STATUS_COLOR[finding.status],
        color=color,
    )
    sev_tag = _style(
        f"[{finding.severity.value.upper():8s}]",
        _SEVERITY_COLOR[finding.severity],
        color=color,
    )
    loc = f" @ {finding.location}" if finding.location else ""
    header = (
        f"{status_tag}{sev_tag} {finding.id} {finding.title} ({finding.target}{loc})"
    )
    lines = [header, f"  {finding.message}"]
    if finding.status in (CheckStatus.WARN, CheckStatus.FAIL) and finding.remediation:
        lines.append(f"  Fix: {finding.remediation}")
    return lines


def render_terminal(report: AuditReport, *, color: bool = True) -> str:
    """Render a deterministic human-readable terminal report."""
    summary = report.summary()
    score = summary["readiness_score"]
    score_color = (
        _ANSI_GREEN if score >= 80 else (_ANSI_YELLOW if score >= 50 else _ANSI_RED)
    )
    by_status = summary["by_status"]
    by_sev = summary["by_severity"]

    banner = _style(
        f"post-quantum-check {report.tool_version} ({report.profile.value} profile)",
        _ANSI_BOLD,
        color=color,
    )
    score_str = _style(f"{score}/100", _ANSI_BOLD + score_color, color=color)

    lines: list[str] = [
        f"{banner} | readiness score: {score_str}",
        (
            f"Summary: {by_status['pass']} pass, {by_status['warn']} warn, "
            f"{by_status['fail']} fail, {by_status['skip']} skip | "
            f"CBOM assets: {summary['total_assets']}"
        ),
        (
            f"Severities: critical={by_sev['critical']}, high={by_sev['high']}, "
            f"medium={by_sev['medium']}, low={by_sev['low']}, info={by_sev['info']}"
        ),
        "",
    ]

    hndl_issues = [
        f
        for f in report.findings
        if f.status in (CheckStatus.FAIL, CheckStatus.WARN)
        and f.urgency == Urgency.HNDL_IMMEDIATE
    ]
    if hndl_issues:
        lines.append(
            _style(
                f"Immediate Harvest-Now-Decrypt-Later (HNDL) priorities ({len(hndl_issues)}):",
                _ANSI_BOLD + _ANSI_RED,
                color=color,
            )
        )
        for finding in hndl_issues:
            lines.append(f"  - {finding.id} ({finding.target}): {finding.title}")
        lines.append("")

    if not report.findings:
        lines.append("No findings recorded.")
        return "\n".join(lines)

    for finding in report.findings:
        lines.extend(_format_finding(finding, color=color))

    return "\n".join(lines)
