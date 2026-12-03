from __future__ import annotations

import json

from post_quantum_check.models import AuditReport


def render_json(report: AuditReport) -> str:
    """Render the audit report as deterministic indented JSON."""
    return json.dumps(report.to_dict(), indent=2)
