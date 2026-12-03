from __future__ import annotations

from post_quantum_check.models import AuditReport
from post_quantum_check.reporters.cyclonedx import render_cyclonedx
from post_quantum_check.reporters.json_reporter import render_json
from post_quantum_check.reporters.markdown import render_markdown
from post_quantum_check.reporters.sarif import render_sarif
from post_quantum_check.reporters.terminal import render_terminal

REPORT_FORMATS: tuple[str, ...] = (
    "terminal",
    "text",
    "json",
    "markdown",
    "cyclonedx",
    "sarif",
)


def render_report(
    report: AuditReport,
    fmt: str = "terminal",
    *,
    color: bool = True,
    verbose: bool = False,
) -> str:
    """Render an ``AuditReport`` in the requested format."""
    normalized = fmt.strip().lower()
    if normalized in ("terminal", "text"):
        return render_terminal(
            report,
            color=color and normalized == "terminal",
            verbose=verbose,
        )
    if normalized == "json":
        return render_json(report)
    if normalized == "markdown":
        return render_markdown(report)
    if normalized == "cyclonedx":
        return render_cyclonedx(report)
    if normalized == "sarif":
        return render_sarif(report)
    raise ValueError(
        f"Unsupported report format {fmt!r}. Expected one of: {', '.join(REPORT_FORMATS)}"
    )


__all__ = [
    "REPORT_FORMATS",
    "render_cyclonedx",
    "render_json",
    "render_markdown",
    "render_report",
    "render_sarif",
    "render_terminal",
]
