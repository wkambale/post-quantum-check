from __future__ import annotations

from post_quantum_check.models import AuditReport, CheckStatus


def _escape_md_cell(value: str | None) -> str:
    if not value:
        return "-"
    return value.replace("|", "\\|").replace("\r\n", " ").replace("\n", " ").strip()


def render_markdown(report: AuditReport) -> str:
    """Render a clean GitHub-flavored Markdown report suitable for PR reviews."""
    summary = report.summary()
    by_status = summary["by_status"]
    by_sev = summary["by_severity"]

    lines: list[str] = [
        "# Post-Quantum Check report",
        "",
        f"- **Tool version**: `{report.tool_version}`",
        f"- **Policy profile**: `{report.profile.value}`",
        f"- **Generated at**: `{report.generated_at}`",
        f"- **Readiness score**: **{summary['readiness_score']}/100**",
        f"- **Findings**: {by_status['pass']} pass, {by_status['warn']} warn, {by_status['fail']} fail, {by_status['skip']} skip",
        (
            f"- **Severities**: critical={by_sev['critical']}, high={by_sev['high']}, "
            f"medium={by_sev['medium']}, low={by_sev['low']}, info={by_sev['info']}"
        ),
        f"- **CBOM assets discovered**: {summary['total_assets']}",
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("No findings recorded.")
    else:
        lines.append(
            "| Status | Severity | Urgency | ID | Target | Summary | Remediation |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for finding in report.findings:
            target = (
                f"{finding.target} (`{finding.location}`)"
                if finding.location and finding.location != finding.target
                else finding.target
            )
            remediation = (
                finding.remediation
                if finding.status in (CheckStatus.WARN, CheckStatus.FAIL)
                else "-"
            )
            lines.append(
                "| "
                + " | ".join(
                    [
                        finding.status.value.upper(),
                        finding.severity.value.upper(),
                        finding.urgency.value,
                        f"`{_escape_md_cell(finding.id)}`",
                        _escape_md_cell(target),
                        _escape_md_cell(finding.message),
                        _escape_md_cell(remediation),
                    ]
                )
                + " |"
            )

    if report.assets:
        lines.extend(
            [
                "",
                "## Cryptographic Bill of Materials (CBOM)",
                "",
                "| Asset | Type | Primitive | Location | Quantum safe | Hybrid | Recommended replacement |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for asset in report.assets:
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_escape_md_cell(asset.name)}`",
                        _escape_md_cell(asset.asset_type),
                        _escape_md_cell(asset.primitive),
                        f"`{_escape_md_cell(asset.location)}`",
                        "yes" if asset.quantum_safe else "no",
                        "yes" if asset.hybrid else "no",
                        _escape_md_cell(asset.recommended_replacement),
                    ]
                )
                + " |"
            )

    return "\n".join(lines)
