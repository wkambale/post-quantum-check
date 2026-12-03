from __future__ import annotations

from collections import defaultdict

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

_STATUS_ORDER: dict[CheckStatus, int] = {
    CheckStatus.FAIL: 0,
    CheckStatus.WARN: 1,
    CheckStatus.SKIP: 2,
    CheckStatus.PASS: 3,
}

_CATEGORY_ORDER: tuple[tuple[str, str], ...] = (
    ("system", "System and runtimes"),
    ("tls", "Live TLS endpoints"),
    ("ssh", "SSH keys and configuration"),
    ("dependency", "Dependencies and containers"),
    ("codebase", "Codebase findings"),
)

_GROUPED_CATEGORIES = frozenset({"dependency", "codebase"})
_MAX_SAMPLE_LOCATIONS = 5
_MAX_PRIORITY_ACTIONS = 5


def _style(text: str, code: str, *, color: bool) -> str:
    if not color or not code:
        return text
    return f"{code}{text}{_ANSI_RESET}"


def _section_counts(findings: list[Finding]) -> str:
    counts: dict[CheckStatus, int] = {
        CheckStatus.FAIL: 0,
        CheckStatus.WARN: 0,
        CheckStatus.PASS: 0,
        CheckStatus.SKIP: 0,
    }
    for item in findings:
        counts[item.status] += 1
    parts = [
        f"{counts[st]} {st.value}"
        for st in (
            CheckStatus.FAIL,
            CheckStatus.WARN,
            CheckStatus.PASS,
            CheckStatus.SKIP,
        )
        if counts[st] > 0
    ]
    return ", ".join(parts)


def _format_single_finding(
    finding: Finding,
    *,
    color: bool,
    show_location: bool = True,
) -> list[str]:
    status_tag = _style(
        f"[{finding.status.value.upper():4s}]",
        _STATUS_COLOR[finding.status],
        color=color,
    )
    if finding.status in (CheckStatus.FAIL, CheckStatus.WARN):
        sev_tag = _style(
            f"[{finding.severity.value.upper():8s}]",
            _SEVERITY_COLOR[finding.severity],
            color=color,
        )
    else:
        sev_tag = " " * 10
    hndl_tag = (
        " " + _style("[HNDL]", _ANSI_BOLD + _ANSI_RED, color=color)
        if finding.status in (CheckStatus.FAIL, CheckStatus.WARN)
        and finding.urgency == Urgency.HNDL_IMMEDIATE
        else ""
    )
    loc = (
        f" @ {finding.location}"
        if show_location and finding.location and finding.location != finding.target
        else ""
    )
    target_part = f" ({finding.target}{loc})" if finding.target else ""
    lines = [
        f"  {status_tag} {sev_tag} {finding.id}  {finding.title}{target_part}{hndl_tag}",
        f"         {finding.message}",
    ]
    if (
        finding.status in (CheckStatus.WARN, CheckStatus.FAIL)
        and finding.remediation
        and finding.remediation != "None required."
    ):
        lines.append(f"         Fix: {finding.remediation}")
    elif (
        finding.status == CheckStatus.SKIP
        and finding.remediation
        and finding.remediation != "None required."
    ):
        lines.append(f"         Action: {finding.remediation}")
    return lines


def _format_grouped_findings(findings: list[Finding], *, color: bool) -> list[str]:
    groups: dict[tuple[CheckStatus, Severity, str], list[Finding]] = defaultdict(list)
    for item in findings:
        groups[(item.status, item.severity, item.id)].append(item)

    ordered_keys = sorted(
        groups.keys(),
        key=lambda k: (_STATUS_ORDER[k[0]], -k[1].rank, k[2]),
    )

    lines: list[str] = []
    for status, severity, rule_id in ordered_keys:
        items = groups[(status, severity, rule_id)]
        first = items[0]
        count = len(items)
        status_tag = _style(
            f"[{status.value.upper():4s}]",
            _STATUS_COLOR[status],
            color=color,
        )

        if status == CheckStatus.PASS:
            noun = "location" if count == 1 else "locations"
            lines.append(
                f"  {status_tag} {' ' * 10} {rule_id}  {first.title} ({count} {noun})"
            )
            continue

        if status == CheckStatus.SKIP:
            for skip_item in items:
                lines.extend(
                    _format_single_finding(skip_item, color=color, show_location=False)
                )
            continue

        sev_tag = _style(
            f"[{severity.value.upper():8s}]",
            _SEVERITY_COLOR[severity],
            color=color,
        )
        hndl_tag = (
            " " + _style("[HNDL]", _ANSI_BOLD + _ANSI_RED, color=color)
            if first.urgency == Urgency.HNDL_IMMEDIATE
            else ""
        )
        noun = "occurrence" if count == 1 else "occurrences"
        lines.append(
            f"  {status_tag} {sev_tag} {rule_id}  {first.title} ({count} {noun}){hndl_tag}"
        )

        locations: list[str] = []
        seen_locs: set[str] = set()
        for item in items:
            loc = item.location or item.target
            if loc and loc not in seen_locs:
                seen_locs.add(loc)
                locations.append(loc)
        if locations:
            sample = locations[:_MAX_SAMPLE_LOCATIONS]
            extra = len(locations) - len(sample)
            label = "Location" if len(locations) == 1 else "Locations"
            suffix = f" (+{extra} more)" if extra > 0 else ""
            lines.append(f"         {label}: {', '.join(sample)}{suffix}")

        if first.remediation and first.remediation != "None required.":
            lines.append(f"         Fix: {first.remediation}")

    return lines


def _format_priority_actions(findings: list[Finding], *, color: bool) -> list[str]:
    action_groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for item in findings:
        if item.status in (CheckStatus.FAIL, CheckStatus.WARN):
            action_groups[(item.id, item.category)].append(item)

    if not action_groups:
        return []

    ranked = sorted(
        action_groups.values(),
        key=lambda items: (
            0 if items[0].urgency == Urgency.HNDL_IMMEDIATE else 1,
            -items[0].severity.rank,
            _STATUS_ORDER[items[0].status],
            items[0].id,
        ),
    )

    lines: list[str] = [
        _style("Priority next steps (HNDL first):", _ANSI_BOLD, color=color)
    ]
    for idx, items in enumerate(ranked[:_MAX_PRIORITY_ACTIONS], start=1):
        first = items[0]
        sev_tag = _style(
            f"[{first.severity.value.upper():8s}]",
            _SEVERITY_COLOR[first.severity],
            color=color,
        )
        hndl = (
            " " + _style("[HNDL]", _ANSI_BOLD + _ANSI_RED, color=color)
            if first.urgency == Urgency.HNDL_IMMEDIATE
            else ""
        )
        if len(items) == 1:
            scope = first.target
        else:
            unit = "locations" if first.category in _GROUPED_CATEGORIES else "targets"
            scope = f"{len(items)} {unit}"
        action = first.remediation or first.title
        lines.append(f"  {idx}. {sev_tag} {first.id} ({scope}){hndl}: {action}")

    remaining = len(ranked) - _MAX_PRIORITY_ACTIONS
    if remaining > 0:
        lines.append(
            f"  ... and {remaining} more rule(s); pass --verbose to inspect all."
        )
    return lines


def render_terminal(
    report: AuditReport,
    *,
    color: bool = True,
    verbose: bool = False,
) -> str:
    """Render a deterministic, structured human-readable terminal report."""
    summary = report.summary()
    score = summary["readiness_score"]
    score_color = (
        _ANSI_GREEN if score >= 80 else (_ANSI_YELLOW if score >= 50 else _ANSI_RED)
    )
    by_status = summary["by_status"]
    by_sev = summary["by_severity"]

    banner = _style(
        f"Post-Quantum Check {report.tool_version} ({report.profile.value} profile)",
        _ANSI_BOLD,
        color=color,
    )
    score_str = _style(f"{score}/100", _ANSI_BOLD + score_color, color=color)

    lines: list[str] = [
        f"{banner} | readiness score: {score_str}",
        "-" * 72,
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

    if not report.findings:
        lines.append("No findings recorded.")
        return "\n".join(lines)

    by_category: dict[str, list[Finding]] = defaultdict(list)
    for finding in report.findings:
        by_category[finding.category].append(finding)

    ordered_sections: list[tuple[str, str]] = list(_CATEGORY_ORDER)
    known = {cat for cat, _ in _CATEGORY_ORDER}
    for extra_cat in sorted(by_category):
        if extra_cat not in known:
            ordered_sections.append((extra_cat, extra_cat.replace("_", " ").title()))

    section_num = 0
    for cat_key, cat_title in ordered_sections:
        cat_findings = by_category.get(cat_key)
        if not cat_findings:
            continue
        section_num += 1
        counts = _section_counts(cat_findings)
        lines.append(
            _style(
                f"{section_num}. {cat_title} ({counts})",
                _ANSI_BOLD + _ANSI_CYAN,
                color=color,
            )
        )
        if not verbose and cat_key in _GROUPED_CATEGORIES:
            lines.extend(_format_grouped_findings(cat_findings, color=color))
        else:
            sorted_items = sorted(
                cat_findings,
                key=lambda f: (
                    _STATUS_ORDER[f.status],
                    -f.severity.rank,
                    f.target,
                    f.id,
                ),
            )
            for item in sorted_items:
                lines.extend(_format_single_finding(item, color=color))
        lines.append("")

    priority_lines = _format_priority_actions(report.findings, color=color)
    if priority_lines:
        lines.extend(priority_lines)
        lines.append("")

    if not verbose:
        lines.append(
            _style(
                "Tip: Re-run with --verbose for per-file details, or --format markdown|cyclonedx|sarif --output <file>.",
                _ANSI_DIM,
                color=color,
            )
        )

    return "\n".join(lines).rstrip()
