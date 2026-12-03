from __future__ import annotations

import json
import re
from typing import Any

from post_quantum_check.models import AuditReport, CheckStatus, Finding, Severity

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFO_URI = "https://github.com/wkambale/post-quantum-check"
_LINE_SUFFIX_RE = re.compile(r"^(.*):(\d+)$")


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _parse_location(finding: Finding) -> dict[str, Any]:
    raw = finding.location or finding.target
    match = _LINE_SUFFIX_RE.match(raw)
    if match:
        uri = match.group(1).replace("\\", "/")
        start_line = max(1, int(match.group(2)))
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": start_line},
            }
        }
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": raw.replace("\\", "/")},
        }
    }


def render_sarif(report: AuditReport) -> str:
    """Render a SARIF 2.1.0 JSON report compatible with GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.status in (CheckStatus.PASS, CheckStatus.SKIP):
            continue

        if finding.id not in rules_by_id:
            rules_by_id[finding.id] = {
                "id": finding.id,
                "name": finding.id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.message},
                "help": {"text": finding.remediation},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
                "properties": {
                    "category": finding.category,
                    "pqc_urgency": finding.urgency.value,
                    "tags": [
                        "security",
                        "cryptography",
                        "post-quantum",
                        finding.category,
                    ],
                },
            }

        message_text = finding.message
        if finding.remediation:
            message_text = f"{finding.message} Remediation: {finding.remediation}"

        results.append(
            {
                "ruleId": finding.id,
                "level": _sarif_level(finding.severity),
                "message": {"text": message_text},
                "locations": [_parse_location(finding)],
                "properties": {
                    "pqc_severity": finding.severity.value,
                    "pqc_status": finding.status.value,
                    "pqc_urgency": finding.urgency.value,
                    "pqc_profile": report.profile.value,
                    "target": finding.target,
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "post-quantum-check",
                        "version": report.tool_version,
                        "informationUri": _INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
