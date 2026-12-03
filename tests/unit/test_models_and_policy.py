from __future__ import annotations

import json

import pytest

from post_quantum_check import (
    CNSA2_MILESTONES,
    AuditReport,
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
    __version__,
    assess_algorithm,
    get_policy,
    parse_semver,
    redact_metadata,
    redact_sensitive_text,
    version_at_least,
)
from post_quantum_check.cli import evaluate_exit_code, main


def test_policy_profiles_and_version_helpers() -> None:
    hybrid = get_policy(Profile.HYBRID)
    cnsa2 = get_policy("cnsa2")

    assert hybrid.profile == Profile.HYBRID
    assert "X25519MLKEM768" in hybrid.preferred_tls_groups
    assert "mlkem768x25519-sha256" in hybrid.preferred_ssh_kex
    assert hybrid.preferred_kem == "ML-KEM-768"
    assert hybrid.preferred_dsa == "ML-DSA-65"

    assert cnsa2.profile == Profile.CNSA2
    assert cnsa2.min_tls_version == "TLSv1.3"
    assert cnsa2.preferred_kem == "ML-KEM-1024"
    assert cnsa2.preferred_dsa == "ML-DSA-87"
    assert cnsa2.preferred_symmetric == ("AES-256-GCM",)
    assert len(CNSA2_MILESTONES) == 4

    assert parse_semver("OpenSSL 3.5.9 29 Sep 2026") == (3, 5, 9)
    assert parse_semver("OpenSSH_10.5p1") == (10, 5, 0)
    assert parse_semver("unknown") == (0, 0, 0)
    assert version_at_least((3, 5, 9), (3, 5, 0)) is True
    assert version_at_least((3, 0, 15), (3, 5, 0)) is False


def test_assess_algorithm_for_hybrid_and_cnsa2() -> None:
    assert assess_algorithm("X25519MLKEM768").quantum_safe is True
    assert assess_algorithm("X25519MLKEM768").hybrid is True
    assert (
        assess_algorithm("X25519MLKEM768", profile=Profile.CNSA2).severity
        == Severity.LOW
    )
    assert (
        assess_algorithm("ML-KEM-1024", profile=Profile.CNSA2).severity == Severity.INFO
    )
    assert (
        assess_algorithm("ML-KEM-768", profile=Profile.HYBRID).severity == Severity.INFO
    )
    assert (
        assess_algorithm("ML-KEM-768", profile=Profile.CNSA2).severity == Severity.LOW
    )
    assert assess_algorithm("AES-256-GCM").quantum_safe is True
    assert assess_algorithm("MD5").severity == Severity.CRITICAL
    assert assess_algorithm("AES-128-CBC").severity == Severity.MEDIUM
    assert assess_algorithm("RSA-2048").urgency == Urgency.HNDL_IMMEDIATE
    assert assess_algorithm("ECDSA-P256").urgency == Urgency.TRANSITION_SOON
    assert assess_algorithm("CUSTOM-ALGO").severity == Severity.LOW


def test_finding_secret_redaction_and_report_scoring() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END PRIVATE KEY-----"
    assert "TOPSECRETKEYDATA" not in redact_sensitive_text(f"Found {pem}")

    redacted = redact_metadata(
        {
            "private_key": "SHOULD_NOT_LEAK",
            "passphrase": "SECRET_PW",
            "nested": {"secret_key": "NESTED_SECRET", "safe": "ok"},
            "items": [pem, "plain"],
        }
    )
    assert redacted["private_key"] == "<redacted>"
    assert redacted["passphrase"] == "<redacted>"
    assert redacted["nested"]["secret_key"] == "<redacted>"
    assert redacted["nested"]["safe"] == "ok"
    assert "TOPSECRETKEYDATA" not in redacted["items"][0]

    finding_pass = Finding(
        id="PQC-001",
        title="Hybrid TLS ready",
        category="system",
        severity=Severity.INFO,
        status=CheckStatus.PASS,
        urgency=Urgency.COMPLIANT,
        target="localhost",
        message="OpenSSL 3.5+ detected",
        remediation="None required",
    )
    finding_high = Finding(
        id="PQC-002",
        title="Classical RSA key exchange",
        category="tls",
        severity=Severity.HIGH,
        status=CheckStatus.FAIL,
        urgency=Urgency.HNDL_IMMEDIATE,
        target="api.example.com",
        location="api.example.com:443",
        algorithm="RSA-2048",
        message=f"Leaked {pem}",
        remediation="Enable X25519MLKEM768",
        metadata={"private_key": "CANARY_SECRET"},
    )
    assert "TOPSECRETKEYDATA" not in finding_high.message
    assert finding_high.metadata["private_key"] == "<redacted>"

    asset = CryptoAsset(
        name="X25519MLKEM768",
        asset_type="algorithm",
        primitive="kem",
        location="system:openssl",
        quantum_safe=True,
        hybrid=True,
    )
    report = AuditReport(
        tool_version=__version__,
        profile=Profile.HYBRID,
        findings=[finding_pass, finding_high],
        assets=[asset],
    )
    assert report.readiness_score() == 85
    assert report.has_failures(Severity.HIGH) is True
    assert report.has_failures(Severity.CRITICAL) is False
    assert evaluate_exit_code(report, Severity.HIGH) == 1
    assert evaluate_exit_code(report, Severity.CRITICAL) == 0
    assert evaluate_exit_code(report, None) == 0

    serialized = report.to_dict()
    assert serialized["tool"] == "post-quantum-check"
    assert serialized["summary"]["total_findings"] == 2
    assert serialized["summary"]["total_assets"] == 1
    assert serialized["assets"][0]["name"] == "X25519MLKEM768"

    empty_report = AuditReport(tool_version=__version__, profile=Profile.HYBRID)
    assert empty_report.readiness_score() == 100


def test_cli_policy_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "Post-Quantum Check" in capsys.readouterr().out

    assert main(["policy", "--profile", "hybrid"]) == 0
    out_text = capsys.readouterr().out
    assert "X25519MLKEM768" in out_text
    assert "NSA CNSA 2.0 milestones" in out_text

    assert main(["policy", "--profile", "cnsa2", "--format", "json"]) == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["profile"] == "cnsa2"
    assert out_json["preferred_kem"] == "ML-KEM-1024"
    assert out_json["preferred_dsa"] == "ML-DSA-87"
