from __future__ import annotations

import json
from collections.abc import Sequence

import pytest

from post_quantum_check import (
    CheckStatus,
    CommandRunner,
    Profile,
    Severity,
    audit_system,
)
from post_quantum_check.auditors.system import CommandResult, default_command_runner
from post_quantum_check.cli import main


def _fake_runner(
    responses: dict[tuple[str, ...], CommandResult | None],
) -> CommandRunner:
    def _run(args: Sequence[str], timeout: float = 5.0) -> CommandResult | None:
        return responses.get(tuple(args))

    return _run


def test_audit_system_modern_pqc_ready_host() -> None:
    runner = _fake_runner(
        {
            ("openssl", "version"): CommandResult(0, "OpenSSL 3.5.9 29 Sep 2026\n", ""),
            ("openssl", "list", "-kem-algorithms"): CommandResult(
                0, "X25519MLKEM768\nSecP384r1MLKEM1024\nML-KEM-768\nML-KEM-1024\n", ""
            ),
            ("openssl", "list", "-signature-algorithms"): CommandResult(
                0, "ML-DSA-65\nML-DSA-87\n", ""
            ),
            ("ssh", "-V"): CommandResult(0, "", "OpenSSH_10.5p1, LibreSSL 3.3.6\n"),
            ("ssh", "-Q", "kex"): CommandResult(
                0, "mlkem768x25519-sha256\nsntrup761x25519-sha512\n", ""
            ),
            ("ssh", "-Q", "key"): CommandResult(
                0, "ssh-ed25519\nssh-mldsa44-ed25519@openssh.com\n", ""
            ),
            ("ssh", "-Q", "cipher"): CommandResult(
                0, "aes256-gcm@openssh.com\nchacha20-poly1305@openssh.com\n", ""
            ),
            (
                "node",
                "-e",
                "const c=require('node:crypto');console.log(JSON.stringify({node:process.versions.node,openssl:process.versions.openssl,kem:typeof c.encapsulate==='function'}))",
            ): CommandResult(
                0, '{"node":"26.13.1","openssl":"4.1.0","kem":true}\n', ""
            ),
            ("go", "version"): CommandResult(
                0, "go version go1.26.1 darwin/arm64\n", ""
            ),
            ("java", "-version"): CommandResult(0, "", 'openjdk version "25.0.1"\n'),
            ("curl", "--version"): CommandResult(
                0, "curl 8.15.0 (aarch64-apple-darwin) OpenSSL/3.5.9\n", ""
            ),
        }
    )

    findings, assets = audit_system(
        profile=Profile.HYBRID,
        runner=runner,
        os_name="Darwin",
        python_openssl="OpenSSL 3.5.9 29 Sep 2026",
        python_has_tls13=True,
    )
    by_id = {f.id: f for f in findings}
    assert by_id["SYS-OPENSSL-PQC"].status == CheckStatus.PASS
    assert by_id["SYS-OPENSSH-KEX"].status == CheckStatus.PASS
    assert by_id["SYS-PYTHON-SSL"].status == CheckStatus.PASS
    assert by_id["SYS-NODE-PQC"].status == CheckStatus.PASS
    assert by_id["SYS-GO-PQC"].status == CheckStatus.PASS
    assert by_id["SYS-JAVA-PQC"].status == CheckStatus.PASS
    assert by_id["SYS-CURL-TLS"].status == CheckStatus.PASS
    assert len(assets) >= 4

    cnsa_findings, _ = audit_system(
        profile=Profile.CNSA2,
        runner=runner,
        os_name="Linux",
        python_openssl="OpenSSL 3.5.9 29 Sep 2026",
        python_has_tls13=True,
    )
    assert {f.id: f.status for f in cnsa_findings}[
        "SYS-OPENSSL-PQC"
    ] == CheckStatus.PASS


def test_audit_system_legacy_host_flags_all_upgrade_paths() -> None:
    runner = _fake_runner(
        {
            ("openssl", "version"): CommandResult(0, "OpenSSL 3.0.15 3 Sep 2024\n", ""),
            ("openssl", "list", "-kem-algorithms"): CommandResult(0, "X25519\n", ""),
            ("openssl", "list", "-signature-algorithms"): CommandResult(0, "RSA\n", ""),
            ("ssh", "-V"): CommandResult(0, "", "OpenSSH_9.6p1 Ubuntu-3\n"),
            ("ssh", "-Q", "kex"): CommandResult(0, "curve25519-sha256\n", ""),
            ("ssh", "-Q", "key"): CommandResult(0, "ssh-ed25519\n", ""),
            ("ssh", "-Q", "cipher"): CommandResult(0, "aes256-gcm@openssh.com\n", ""),
            (
                "node",
                "-e",
                "const c=require('node:crypto');console.log(JSON.stringify({node:process.versions.node,openssl:process.versions.openssl,kem:typeof c.encapsulate==='function'}))",
            ): CommandResult(
                0, '{"node":"22.14.0","openssl":"3.0.15","kem":false}\n', ""
            ),
            ("go", "version"): CommandResult(
                0, "go version go1.22.5 linux/amd64\n", ""
            ),
            ("java", "-version"): CommandResult(0, "", 'openjdk version "21.0.4"\n'),
            ("curl", "--version"): CommandResult(
                0, "curl 8.5.0 (x86_64-pc-linux-gnu) OpenSSL/3.0.15\n", ""
            ),
        }
    )

    findings, _ = audit_system(
        profile=Profile.HYBRID,
        runner=runner,
        os_name="Linux",
        python_openssl="OpenSSL 3.0.15 3 Sep 2024",
        python_has_tls13=True,
    )
    by_id = {f.id: f for f in findings}
    assert by_id["SYS-OPENSSL-PQC"].status == CheckStatus.FAIL
    assert by_id["SYS-OPENSSL-PQC"].severity == Severity.HIGH
    assert by_id["SYS-OPENSSH-KEX"].status == CheckStatus.FAIL
    assert by_id["SYS-PYTHON-SSL"].status == CheckStatus.WARN
    assert by_id["SYS-NODE-PQC"].status == CheckStatus.WARN
    assert by_id["SYS-GO-PQC"].status == CheckStatus.WARN
    assert by_id["SYS-JAVA-PQC"].status == CheckStatus.WARN
    assert by_id["SYS-CURL-TLS"].status == CheckStatus.WARN


def test_audit_system_sntrup_and_missing_binaries_across_oses() -> None:
    runner_sntrup = _fake_runner(
        {
            ("ssh", "-V"): CommandResult(0, "", "OpenSSH_9.7p1\n"),
            ("ssh", "-Q", "kex"): CommandResult(0, "sntrup761x25519-sha512\n", ""),
            ("ssh", "-Q", "key"): CommandResult(0, "ssh-ed25519\n", ""),
            ("ssh", "-Q", "cipher"): CommandResult(0, "aes256-gcm@openssh.com\n", ""),
        }
    )
    findings, _ = audit_system(
        profile=Profile.HYBRID, runner=runner_sntrup, os_name="Windows"
    )
    by_id = {f.id: f for f in findings}
    assert by_id["SYS-OPENSSL-MISSING"].status == CheckStatus.SKIP
    assert "winget" in by_id["SYS-OPENSSL-MISSING"].remediation.lower()
    assert by_id["SYS-OPENSSH-KEX"].status == CheckStatus.WARN

    # Completely missing ssh/openssl
    empty_findings, _ = audit_system(
        profile=Profile.HYBRID, runner=_fake_runner({}), os_name="Darwin"
    )
    empty_by_id = {f.id: f for f in empty_findings}
    assert empty_by_id["SYS-OPENSSH-MISSING"].status == CheckStatus.SKIP
    assert "brew install openssh" in empty_by_id["SYS-OPENSSH-MISSING"].remediation


def test_default_command_runner_and_cli_system_command(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert default_command_runner(["definitely-not-a-real-binary-xyz"]) is None
    res = default_command_runner(["python3", "--version"])
    if res is not None:
        assert res.returncode == 0

    assert main(["system", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "post-quantum-check"
    assert len(payload["findings"]) >= 1

    assert main(["system", "--format", "text"]) == 0
    assert "readiness score" in capsys.readouterr().out
