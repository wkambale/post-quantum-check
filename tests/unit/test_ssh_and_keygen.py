from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import subprocess
import threading
from collections.abc import Sequence
from pathlib import Path

import pytest

from post_quantum_check import (
    CheckStatus,
    CommandRunner,
    Profile,
    Severity,
    SshHostProbeResult,
    apply_ssh_keygen_plan,
    audit_ssh,
    build_ssh_keygen_plan,
    render_ssh_keygen_plan,
)
from post_quantum_check.auditors.ssh import (
    evaluate_ssh_host_probe,
    parse_ssh_kexinit_payload,
    probe_ssh_host,
)
from post_quantum_check.auditors.system import CommandResult
from post_quantum_check.cli import main


def _make_ssh_name_list(items: Sequence[str]) -> bytes:
    raw = ",".join(items).encode("ascii")
    return struct.pack(">I", len(raw)) + raw


def _build_kexinit_packet(
    kex: Sequence[str], host_keys: Sequence[str], ciphers: Sequence[str]
) -> bytes:
    payload = (
        bytes([20])
        + b"\x00" * 16
        + _make_ssh_name_list(kex)
        + _make_ssh_name_list(host_keys)
        + _make_ssh_name_list(ciphers)
        + _make_ssh_name_list(ciphers)
    )
    pad_len = 8 - ((len(payload) + 5) % 8)
    if pad_len < 4:
        pad_len += 8
    pkt_len = len(payload) + pad_len + 1
    return struct.pack(">IB", pkt_len, pad_len) + payload + (b"\x00" * pad_len)


def test_parse_and_live_probe_ssh_kexinit() -> None:
    pkt = _build_kexinit_packet(
        ["mlkem768x25519-sha256", "curve25519-sha256"],
        ["ssh-ed25519"],
        ["aes256-gcm@openssh.com"],
    )
    pkt_len = struct.unpack(">I", pkt[:4])[0]
    pad_len = pkt[4]
    payload = pkt[5 : 4 + pkt_len - pad_len]
    kex, host_keys, ciphers = parse_ssh_kexinit_payload(payload)
    assert "mlkem768x25519-sha256" in kex
    assert "ssh-ed25519" in host_keys
    assert "aes256-gcm@openssh.com" in ciphers

    with pytest.raises(ValueError, match="SSH_MSG_KEXINIT"):
        parse_ssh_kexinit_payload(b"\x01short")

    # Live loopback TCP SSH KEXINIT server
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve_once() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"SSH-2.0-OpenSSH_10.5\r\n")
            conn.recv(256)
            conn.sendall(pkt)

    thread = threading.Thread(target=serve_once, daemon=True)
    thread.start()
    try:
        res = probe_ssh_host("127.0.0.1", port=port, timeout=3.0)
        assert res.connected is True
        assert res.banner == "SSH-2.0-OpenSSH_10.5"
        assert "mlkem768x25519-sha256" in res.kex_algorithms
        findings, assets = evaluate_ssh_host_probe(res, Profile.HYBRID)
        assert findings[0].status == CheckStatus.PASS
        assert assets[0].quantum_safe is True
    finally:
        srv.close()
        thread.join(timeout=2.0)


def test_evaluate_ssh_host_probe_variants() -> None:
    sntrup_res = SshHostProbeResult(
        host="legacy.example.com",
        port=22,
        connected=True,
        banner="SSH-2.0-OpenSSH_9.6",
        kex_algorithms=("sntrup761x25519-sha512", "curve25519-sha256"),
        ciphers_c2s=("aes256-gcm@openssh.com",),
    )
    assert (
        evaluate_ssh_host_probe(sntrup_res, Profile.HYBRID)[0][0].status
        == CheckStatus.WARN
    )

    classical_res = SshHostProbeResult(
        host="old.example.com",
        port=22,
        connected=True,
        banner="SSH-2.0-OpenSSH_8.4",
        kex_algorithms=("curve25519-sha256",),
        ciphers_c2s=("aes128-ctr",),
    )
    classical_ids = {f.id: f for f in evaluate_ssh_host_probe(classical_res)[0]}
    assert classical_ids["SSH-HOST-KEX"].severity == Severity.HIGH
    assert classical_ids["SSH-HOST-CIPHER"].status == CheckStatus.WARN

    down_res = SshHostProbeResult(
        host="down.example.com", port=22, connected=False, error="timed out"
    )
    assert evaluate_ssh_host_probe(down_res)[0][0].id == "SSH-HOST-CONNECT-FAIL"


def test_audit_local_ssh_keys_and_configs(tmp_path: Path) -> None:
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "id_dsa.pub").write_text(
        "ssh-dss AAAAB3Nza old@host\n", encoding="utf-8"
    )
    (ssh_dir / "id_rsa.pub").write_text(
        "ssh-rsa AAAAB3Nza rsa@host\n", encoding="utf-8"
    )
    (ssh_dir / "id_ed25519.pub").write_text(
        "ssh-ed25519 AAAAC3Nza ed@host\n", encoding="utf-8"
    )
    (ssh_dir / "id_pq.pub").write_text(
        "ssh-mldsa44-ed25519@openssh.com AAAA pq@host\n", encoding="utf-8"
    )
    (ssh_dir / "id_ecdsa.pub").write_text(
        "ecdsa-sha2-nistp256 AAAA ec@host\n", encoding="utf-8"
    )
    priv = ssh_dir / "id_rsa"
    priv.write_text("FAKE PRIVATE KEY MATERIAL", encoding="utf-8")
    if os.name == "posix":
        priv.chmod(0o644)

    (ssh_dir / "config").write_text(
        "Host *\n  KexAlgorithms curve25519-sha256\n  Ciphers aes128-cbc\n",
        encoding="utf-8",
    )
    sshd_cfg = tmp_path / "sshd_config"
    sshd_cfg.write_text(
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
        "Ciphers aes256-gcm@openssh.com\n",
        encoding="utf-8",
    )

    def fake_runner(args: Sequence[str], timeout: float = 5.0) -> CommandResult | None:
        if args[:2] == ["ssh-keygen", "-l"] and args[3].endswith("id_rsa.pub"):
            return CommandResult(0, "2048 SHA256:abc rsa@host (RSA)\n", "")
        return None

    findings, assets = audit_ssh(
        ssh_dir=ssh_dir,
        sshd_config_path=sshd_cfg,
        runner=fake_runner,
    )
    by_id = {f.id: f for f in findings}
    assert by_id["SSH-KEY-DSA"].severity == Severity.CRITICAL
    assert by_id["SSH-KEY-RSA"].severity == Severity.HIGH
    assert by_id["SSH-KEY-ED25519"].status == CheckStatus.PASS
    assert by_id["SSH-KEY-PQC"].status == CheckStatus.PASS
    assert by_id["SSH-KEY-ECDSA"].status == CheckStatus.WARN
    assert by_id["SSH-CLIENT-KEX"].status == CheckStatus.FAIL
    assert by_id["SSH-CLIENT-CIPHERS"].status == CheckStatus.FAIL
    assert by_id["SSH-SERVER-KEX"].status == CheckStatus.PASS
    assert by_id["SSH-SERVER-CIPHERS"].status == CheckStatus.PASS
    if os.name == "posix":
        assert by_id["SSH-KEY-PERMS"].severity == Severity.HIGH
    # Ensure private key contents never leaked into any finding
    for finding in findings:
        assert "FAKE PRIVATE KEY MATERIAL" not in json.dumps(finding.to_dict())
    assert len(assets) == 5

    # Missing SSH directory handled cleanly
    missing_findings, _ = audit_ssh(
        ssh_dir=tmp_path / "nonexistent", sshd_config_path=tmp_path / "no_sshd"
    )
    assert missing_findings[0].id == "SSH-DIR-MISSING"


def test_ssh_keygen_plan_apply_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def runner_modern(
        args: Sequence[str], timeout: float = 5.0
    ) -> CommandResult | None:
        if tuple(args) == ("ssh", "-Q", "kex"):
            return CommandResult(0, "mlkem768x25519-sha256\n", "")
        if tuple(args) == ("ssh", "-Q", "key"):
            return CommandResult(
                0, "ssh-ed25519\nssh-mldsa44-ed25519@openssh.com\n", ""
            )
        return None

    def runner_legacy(
        args: Sequence[str], timeout: float = 5.0
    ) -> CommandResult | None:
        return CommandResult(0, "curve25519-sha256\n", "")

    modern_runner: CommandRunner = runner_modern
    legacy_runner: CommandRunner = runner_legacy

    plan_win = build_ssh_keygen_plan(
        mode="hybrid",
        key_path=tmp_path / "id_pq",
        os_name="Windows",
        runner=modern_runner,
    )
    assert plan_win.key_type == "mldsa44-ed25519"
    assert "ssh-keygen -t mldsa44-ed25519" in render_ssh_keygen_plan(plan_win)

    plan_legacy = build_ssh_keygen_plan(
        mode="auto",
        key_path=tmp_path / "id_ed",
        os_name="Linux",
        runner=legacy_runner,
    )
    assert plan_legacy.key_type == "ed25519"
    assert plan_legacy.supports_mlkem_kex is False

    with pytest.raises(ValueError, match="mode"):
        build_ssh_keygen_plan(mode="rsa1024")

    # Dry-run CLI
    assert (
        main(["ssh-keygen", "--mode", "ed25519", "--output", str(tmp_path / "dry")])
        == 0
    )
    assert "dry-run" in capsys.readouterr().out.lower()

    # Live --apply into tmp_path when ssh-keygen is installed
    if shutil.which("ssh-keygen") is not None:
        key_out = tmp_path / "applied_ed25519"
        assert (
            main(
                [
                    "ssh-keygen",
                    "--mode",
                    "ed25519",
                    "--output",
                    str(key_out),
                    "--apply",
                ]
            )
            == 0
        )
        assert key_out.exists() and key_out.with_suffix(".pub").exists()
        assert "Created SSH keypair" in capsys.readouterr().out
        # Refuses to overwrite existing key without --force
        plan_existing = build_ssh_keygen_plan(mode="ed25519", key_path=key_out)
        with pytest.raises(FileExistsError):
            apply_ssh_keygen_plan(plan_existing, force=False)

    # CLI ssh audit on tmp_path
    assert main(["ssh", "--ssh-dir", str(tmp_path), "--format", "json"]) == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["tool"] == "post-quantum-check"


@pytest.mark.skipif(
    os.name != "posix" or shutil.which("bash") is None,
    reason="POSIX bash syntax check",
)
def test_standalone_shell_scripts_pass_bash_syntax_check() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    scripts = sorted((repo_root / "scripts").glob("*.sh"))
    assert len(scripts) >= 3
    for script in scripts:
        res = subprocess.run(
            ["bash", "-n", str(script)], capture_output=True, text=True
        )
        assert res.returncode == 0, f"bash -n failed for {script}: {res.stderr}"
