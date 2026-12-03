from __future__ import annotations

import json

import pytest

from post_quantum_check import (
    AuditReport,
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
    render_cyclonedx,
    render_json,
    render_markdown,
    render_report,
    render_sarif,
    render_terminal,
)


def _sample_report() -> AuditReport:
    return AuditReport(
        tool_version="0.1.1",
        profile=Profile.HYBRID,
        generated_at="2026-12-03T12:00:00Z",
        findings=[
            Finding(
                id="CODE-LEGACY-HASH",
                title="Weak legacy hash algorithm (MD5 or SHA-1)",
                category="codebase",
                severity=Severity.CRITICAL,
                status=CheckStatus.FAIL,
                urgency=Urgency.HNDL_IMMEDIATE,
                target="app.py",
                location="app.py:12",
                algorithm="MD5/SHA-1",
                message="Detected weak hash algorithm.",
                remediation="Replace with SHA-256 or SHA-384.",
            ),
            Finding(
                id="DEP-NODE-ENGINE",
                title="Node engine floor predates native PQC",
                category="dependency",
                severity=Severity.MEDIUM,
                status=CheckStatus.WARN,
                urgency=Urgency.TRANSITION_SOON,
                target="package.json",
                location="package.json",
                message="Node 20 engine detected | upgrade soon.",
                remediation="Use Node 24.7+ or 26.",
            ),
            Finding(
                id="TLS-LOW-NOTE",
                title="Informational note",
                category="tls",
                severity=Severity.LOW,
                status=CheckStatus.WARN,
                urgency=Urgency.HYGIENE,
                target="api.example.com",
                message="Optional cipher hygiene note.",
                remediation="Prefer AES-256-GCM.",
            ),
            Finding(
                id="CODE-PQC-READY",
                title="Post-quantum primitive detected",
                category="codebase",
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                urgency=Urgency.COMPLIANT,
                target="crypto.py",
                location="crypto.py:4",
                message="Detected X25519MLKEM768.",
                remediation="None required.",
            ),
        ],
        assets=[
            CryptoAsset(
                name="MD5/SHA-1",
                asset_type="algorithm",
                primitive="hash",
                location="app.py:12",
                quantum_safe=False,
                recommended_replacement="SHA-384",
            ),
            CryptoAsset(
                name="X25519MLKEM768",
                asset_type="tls-endpoint",
                primitive="tls-kem",
                location="api.example.com:443",
                quantum_safe=True,
                hybrid=True,
            ),
            CryptoAsset(
                name="id_ed25519",
                asset_type="ssh-key",
                primitive="ssh-signature",
                location="~/.ssh/id_ed25519.pub",
                quantum_safe=False,
                recommended_replacement="ssh-mldsa44-ed25519@openssh.com",
            ),
            CryptoAsset(
                name="AES-256-GCM",
                asset_type="algorithm",
                primitive="symmetric",
                location="crypto.py:10",
                quantum_safe=True,
            ),
            CryptoAsset(
                name="custom-op",
                asset_type="algorithm",
                primitive="misc",
                location="other.py:1",
                quantum_safe=False,
            ),
        ],
    )


def test_terminal_reporter_color_and_no_color() -> None:
    report = _sample_report()
    colored = render_terminal(report, color=True)
    plain = render_terminal(report, color=False)

    assert "\033[" in colored
    assert "\033[" not in plain
    assert "HNDL" in plain
    assert "CODE-LEGACY-HASH" in plain
    assert "Fix: Replace with SHA-256 or SHA-384." in plain
    assert "CBOM assets: 5" in plain

    empty = AuditReport(tool_version="0.1.1", profile=Profile.CNSA2)
    empty_out = render_terminal(empty, color=False)
    assert "No findings recorded." in empty_out
    assert "100/100" in empty_out


def test_terminal_reporter_groups_repeated_findings_and_supports_verbose() -> None:
    repeated = [
        Finding(
            id="CODE-LEGACY-HASH",
            title="Weak legacy hash algorithm (MD5 or SHA-1)",
            category="codebase",
            severity=Severity.CRITICAL,
            status=CheckStatus.FAIL,
            urgency=Urgency.HNDL_IMMEDIATE,
            target=f"mod_{i}.py",
            location=f"mod_{i}.py:10",
            message="Detected MD5.",
            remediation="Use SHA-384.",
        )
        for i in range(7)
    ]
    repeated.extend(
        Finding(
            id="CODE-PQC-READY",
            title="Post-quantum primitive detected",
            category="codebase",
            severity=Severity.INFO,
            status=CheckStatus.PASS,
            urgency=Urgency.COMPLIANT,
            target=f"pqc_{i}.py",
            location=f"pqc_{i}.py:1",
            message="Detected X25519MLKEM768.",
            remediation="None required.",
        )
        for i in range(3)
    )
    repeated.append(
        Finding(
            id="SCAN-SKIPPED-BROAD-PATH",
            title="Skipped broad scan",
            category="codebase",
            severity=Severity.INFO,
            status=CheckStatus.SKIP,
            urgency=Urgency.HYGIENE,
            target="/home/user",
            message="Skipped broad path.",
            remediation="Pass a project path.",
        )
    )
    report = AuditReport(
        tool_version="0.1.1",
        profile=Profile.HYBRID,
        findings=repeated,
    )
    # Deduplicated rule penalty: 1 critical rule = -25 -> 75/100 (not 0/100)
    assert report.readiness_score() == 75

    concise = render_terminal(report, color=False, verbose=False)
    assert "1. Codebase findings" in concise
    assert "(7 occurrences)" in concise
    assert "(+2 more)" in concise
    assert "(3 locations)" in concise
    assert "Priority next steps (HNDL first):" in concise
    assert "Tip: Re-run with --verbose" in concise
    assert concise.count("Fix: Use SHA-384.") == 1

    verbose_out = render_terminal(report, color=False, verbose=True)
    assert "mod_6.py:10" in verbose_out
    assert "Tip: Re-run with --verbose" not in verbose_out
    assert verbose_out.count("Fix: Use SHA-384.") == 7


def test_json_and_markdown_reporters() -> None:
    report = _sample_report()

    parsed = json.loads(render_json(report))
    assert parsed["tool"] == "post-quantum-check"
    assert parsed["profile"] == "hybrid"
    assert len(parsed["findings"]) == 4
    assert len(parsed["assets"]) == 5

    md = render_markdown(report)
    assert "# Post-Quantum Check report" in md
    assert "| Status | Severity | Urgency |" in md
    assert "Node 20 engine detected \\| upgrade soon." in md
    assert "## Cryptographic Bill of Materials (CBOM)" in md
    assert "`X25519MLKEM768`" in md

    empty_md = render_markdown(
        AuditReport(tool_version="0.1.1", profile=Profile.HYBRID)
    )
    assert "No findings recorded." in empty_md


def test_cyclonedx_cbom_reporter() -> None:
    report = _sample_report()
    bom = json.loads(render_cyclonedx(report))

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["metadata"]["tools"]["components"][0]["name"] == "post-quantum-check"
    assert len(bom["components"]) == 5

    by_name = {c["name"]: c for c in bom["components"]}
    assert by_name["MD5/SHA-1"]["type"] == "cryptographic-asset"
    assert (
        by_name["MD5/SHA-1"]["cryptoProperties"]["algorithmProperties"]["primitive"]
        == "hash"
    )
    assert (
        by_name["X25519MLKEM768"]["cryptoProperties"]["protocolProperties"]["type"]
        == "tls"
    )
    assert (
        by_name["id_ed25519"]["cryptoProperties"]["relatedCryptoMaterialProperties"][
            "type"
        ]
        == "public-key"
    )
    assert (
        by_name["AES-256-GCM"]["cryptoProperties"]["algorithmProperties"]["primitive"]
        == "ae"
    )


def test_sarif_reporter_maps_severities_and_skips_pass() -> None:
    report = _sample_report()
    sarif = json.loads(render_sarif(report))

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "post-quantum-check"
    # PASS finding is excluded from SARIF alerts
    assert len(run["results"]) == 3

    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["CODE-LEGACY-HASH"]["level"] == "error"
    loc = by_rule["CODE-LEGACY-HASH"]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py"
    assert loc["region"]["startLine"] == 12

    assert by_rule["DEP-NODE-ENGINE"]["level"] == "warning"
    assert by_rule["TLS-LOW-NOTE"]["level"] == "note"
    assert (
        by_rule["TLS-LOW-NOTE"]["locations"][0]["physicalLocation"]["artifactLocation"][
            "uri"
        ]
        == "api.example.com"
    )


def test_render_report_dispatch_and_error() -> None:
    report = _sample_report()
    assert "\033[" not in render_report(report, "text", color=True)
    assert "\033[" in render_report(report, "terminal", color=True)
    assert json.loads(render_report(report, "json"))["tool"] == "post-quantum-check"
    assert "# Post-Quantum Check report" in render_report(report, "markdown")
    assert json.loads(render_report(report, "cyclonedx"))["bomFormat"] == "CycloneDX"
    assert json.loads(render_report(report, "sarif"))["version"] == "2.1.0"

    with pytest.raises(ValueError, match="Unsupported report format"):
        render_report(report, "xml")
