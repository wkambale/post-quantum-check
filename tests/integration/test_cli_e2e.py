from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from post_quantum_check import (
    CommandResult,
    Profile,
    SshHostProbeResult,
    TlsProbeResult,
    run_audit,
)
from post_quantum_check.cli import main


def test_run_audit_combines_all_auditors_deterministically(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "service.py").write_text(
        "import hashlib\nd = hashlib.md5(b'x')\n", encoding="utf-8"
    )
    ssh_dir = tmp_path / "ssh"
    ssh_dir.mkdir()
    (ssh_dir / "id_ed25519.pub").write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host\n",
        encoding="utf-8",
    )

    def fake_runner(argv: Sequence[str], timeout: float) -> CommandResult:
        cmd = argv[0]
        if cmd == "openssl":
            if "version" in argv:
                return CommandResult(0, "OpenSSL 3.5.9 1 Jan 2026\n", "")
            return CommandResult(0, "X25519MLKEM768\nSecP384r1MLKEM1024\n", "")
        if cmd == "ssh":
            if "-V" in argv:
                return CommandResult(0, "", "OpenSSH_10.5p1, OpenSSL 3.5.9\n")
            return CommandResult(0, "mlkem768x25519-sha256\n", "")
        if cmd == "node":
            return CommandResult(0, "v24.10.0\n", "")
        if cmd == "go":
            return CommandResult(0, "go version go1.25.0 linux/amd64\n", "")
        return CommandResult(127, "", "not found")

    def fake_tls_prober(
        host: str, port: int, timeout: float, ca_file: str | None
    ) -> TlsProbeResult:
        return TlsProbeResult(
            host=host,
            port=port,
            connected=True,
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            key_exchange_group="X25519MLKEM768",
            probe_method="openssl",
        )

    def fake_ssh_prober(host: str, port: int, timeout: float) -> SshHostProbeResult:
        return SshHostProbeResult(
            host=host,
            port=port,
            connected=True,
            banner="SSH-2.0-OpenSSH_10.5",
            kex_algorithms=("mlkem768x25519-sha256", "curve25519-sha256"),
            ciphers_c2s=("aes256-gcm@openssh.com",),
        )

    report = run_audit(
        path=repo,
        hosts=["api.example.com"],
        profile=Profile.HYBRID,
        ssh_dir=ssh_dir,
        ssh_host="bastion.example.com",
        runner=fake_runner,
        tls_prober=fake_tls_prober,
        ssh_prober=fake_ssh_prober,
    )

    categories = {f.category for f in report.findings}
    assert {"system", "ssh", "tls", "codebase"}.issubset(categories)
    assert any(f.id == "CODE-LEGACY-HASH" for f in report.findings)
    assert any(f.id == "TLS-KEX-PQC" for f in report.findings)
    assert len(report.assets) >= 4


def test_cli_audit_formats_output_file_and_fail_on(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "legacy.py").write_text(
        "import hashlib\nval = hashlib.md5(b'1')\n", encoding="utf-8"
    )
    sarif_file = tmp_path / "reports" / "pqc.sarif"
    cbom_file = tmp_path / "reports" / "cbom.json"
    md_file = tmp_path / "reports" / "report.md"

    rc = main(
        [
            "audit",
            str(repo),
            "--skip-system",
            "--skip-ssh",
            "--format",
            "sarif",
            "--output",
            str(sarif_file),
            "--fail-on",
            "high",
        ]
    )
    assert rc == 1
    assert sarif_file.exists()
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert any(r["ruleId"] == "CODE-LEGACY-HASH" for r in sarif["runs"][0]["results"])

    rc_cbom = main(
        [
            "audit",
            str(repo),
            "--skip-system",
            "--skip-ssh",
            "--format",
            "cyclonedx",
            "--output",
            str(cbom_file),
        ]
    )
    assert rc_cbom == 0
    bom = json.loads(cbom_file.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"

    rc_md = main(
        [
            "audit",
            str(repo),
            "--skip-system",
            "--skip-ssh",
            "--format",
            "markdown",
            "--output",
            str(md_file),
        ]
    )
    assert rc_md == 0
    assert "# Post-Quantum Check report" in md_file.read_text(encoding="utf-8")

    rc_term = main(
        [
            "audit",
            str(repo),
            "--skip-system",
            "--skip-ssh",
            "--format",
            "terminal",
            "--no-color",
        ]
    )
    assert rc_term == 0
    captured = capsys.readouterr()
    assert "\033[" not in captured.out
    assert "CODE-LEGACY-HASH" in captured.out
    assert "1. Codebase findings" in captured.out
    assert "[1/1] Scanning codebase" in captured.err

    # --quiet suppresses progress on stderr, and --verbose expands output
    rc_quiet = main(
        [
            "audit",
            str(repo),
            "--skip-system",
            "--skip-ssh",
            "--format",
            "terminal",
            "--no-color",
            "--quiet",
            "--verbose",
        ]
    )
    assert rc_quiet == 0
    quiet_cap = capsys.readouterr()
    assert quiet_cap.err == ""
    assert "Tip: Re-run with --verbose" not in quiet_cap.out


def test_dockerfile_and_github_action_present_and_hardened() -> None:
    root = Path(__file__).resolve().parents[2]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in dockerfile
    assert "USER pqc" in dockerfile
    assert 'ENTRYPOINT ["post-quantum-check"]' in dockerfile

    action_yml = (root / "action.yml").read_text(encoding="utf-8")
    assert 'using: "composite"' in action_yml
    assert "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0" in action_yml
    # Ensure inputs are passed via env vars rather than interpolated directly in bash
    assert "PQC_COMMAND: ${{ inputs.command }}" in action_yml
    assert "PQC_PATH: ${{ inputs.path }}" in action_yml
