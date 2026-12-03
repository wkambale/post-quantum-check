from __future__ import annotations

import os
import platform
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from post_quantum_check.auditors.system import CommandRunner, default_command_runner

HARDENED_SSH_CONFIG_BLOCK = """# Post-Quantum Check (post-quantum-check) hybrid SSH transition block
Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
    Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    HostKeyAlgorithms ssh-mldsa44-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
"""

HARDENED_SSHD_DROPIN = """# /etc/ssh/sshd_config.d/99-pqc-hybrid.conf
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
"""


@dataclass(frozen=True)
class SshKeygenPlan:
    """Deterministic, cross-OS plan for generating a modern or hybrid PQC SSH key."""

    os_name: str
    mode: str
    key_type: str
    key_path: Path
    comment: str
    supports_hybrid_auth_key: bool
    supports_mlkem_kex: bool
    command: tuple[str, ...]
    shell_preview: str
    ssh_config_snippet: str
    notes: tuple[str, ...]


def detect_openssh_keygen_capabilities(
    runner: CommandRunner | None = None,
) -> tuple[bool, bool]:
    """Return ``(supports_mlkem_kex, supports_hybrid_mldsa_key)`` for local OpenSSH."""
    active_runner = default_command_runner if runner is None else runner
    kex_res = active_runner(["ssh", "-Q", "kex"], 5.0)
    key_res = active_runner(["ssh", "-Q", "key"], 5.0)
    kex_out = kex_res.stdout if kex_res and kex_res.returncode == 0 else ""
    key_out = key_res.stdout if key_res and key_res.returncode == 0 else ""
    return (
        "mlkem768x25519-sha256" in kex_out,
        "ssh-mldsa44-ed25519@openssh.com" in key_out,
    )


def build_ssh_keygen_plan(
    *,
    mode: str = "auto",
    key_path: Path | None = None,
    comment: str = "post-quantum-check",
    os_name: str | None = None,
    runner: CommandRunner | None = None,
) -> SshKeygenPlan:
    """Build a safe, non-destructive SSH key generation plan for macOS, Linux, or Windows."""
    if mode not in ("auto", "hybrid", "ed25519"):
        raise ValueError("mode must be 'auto', 'hybrid', or 'ed25519'")

    detected_os = platform.system() if os_name is None else os_name
    supports_mlkem_kex, supports_hybrid_key = detect_openssh_keygen_capabilities(runner)

    if mode == "hybrid" or (mode == "auto" and supports_hybrid_key):
        key_type = "mldsa44-ed25519"
        default_name = "id_mldsa44_ed25519"
    else:
        key_type = "ed25519"
        default_name = "id_ed25519_pqc"

    target_path = (
        Path.home() / ".ssh" / default_name if key_path is None else Path(key_path)
    )
    cmd = (
        "ssh-keygen",
        "-t",
        key_type,
        "-a",
        "100",
        "-C",
        comment,
        "-f",
        str(target_path),
    )

    if detected_os.lower() == "windows":
        shell_preview = (
            f'ssh-keygen -t {key_type} -a 100 -C "{comment}" -f "{target_path}"'
        )
    else:
        shell_preview = " ".join(shlex.quote(arg) for arg in cmd)

    notes: list[str] = []
    if key_type == "mldsa44-ed25519":
        if not supports_hybrid_key:
            notes.append(
                "Local OpenSSH does not yet advertise ssh-mldsa44-ed25519@openssh.com; "
                "upgrade to OpenSSH 10.4+ or use `--mode ed25519`."
            )
        notes.append(
            "Hybrid ML-DSA+Ed25519 user keys require OpenSSH 10.4+ on the remote server. "
            "Keep an `ed25519` key for Git hosting services that do not yet accept PQ user keys."
        )
    else:
        notes.append(
            "Ed25519 keys work across GitHub, GitLab, Bitbucket, and all modern Linux/macOS/Windows hosts, "
            "while OpenSSH 10.0+ `mlkem768x25519-sha256` KEX protects session traffic against HNDL."
        )

    if not supports_mlkem_kex:
        notes.append(
            "Local OpenSSH lacks `mlkem768x25519-sha256` KEX; upgrade OpenSSH to 10.0+ on this OS."
        )

    return SshKeygenPlan(
        os_name=detected_os,
        mode=mode,
        key_type=key_type,
        key_path=target_path,
        comment=comment,
        supports_hybrid_auth_key=supports_hybrid_key,
        supports_mlkem_kex=supports_mlkem_kex,
        command=cmd,
        shell_preview=shell_preview,
        ssh_config_snippet=HARDENED_SSH_CONFIG_BLOCK,
        notes=tuple(notes),
    )


def apply_ssh_keygen_plan(
    plan: SshKeygenPlan,
    *,
    passphrase: str = "",
    force: bool = False,
) -> Path:
    """Execute an ``SshKeygenPlan`` safely without overwriting existing keys unless forced."""
    if plan.key_path.exists() and not force:
        raise FileExistsError(
            f"Refusing to overwrite existing key {plan.key_path}; pass --force or choose a new --output path"
        )
    keygen_bin = shutil.which("ssh-keygen")
    if keygen_bin is None:
        raise RuntimeError("`ssh-keygen` binary not found on PATH")
    plan.key_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        plan.key_path.parent.chmod(0o700)
    if force:
        for candidate in (plan.key_path, plan.key_path.with_suffix(".pub")):
            if candidate.exists():
                candidate.unlink()

    cmd = [
        keygen_bin,
        "-t",
        plan.key_type,
        "-a",
        "100",
        "-C",
        plan.comment,
        "-f",
        str(plan.key_path),
        "-N",
        passphrase,
        "-q",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ssh-keygen failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    if os.name == "posix" and plan.key_path.exists():
        plan.key_path.chmod(0o600)
    return plan.key_path


def render_ssh_keygen_plan(plan: SshKeygenPlan) -> str:
    """Render a human-readable dry-run plan for terminal display."""
    lines = [
        f"post-quantum-check ssh-keygen plan ({plan.os_name}, mode={plan.mode})",
        f"  Key type          : {plan.key_type}",
        f"  Target key path   : {plan.key_path}",
        f"  ML-KEM KEX ready  : {plan.supports_mlkem_kex}",
        f"  Hybrid PQ key     : {plan.supports_hybrid_auth_key}",
        "",
        "Command (dry-run; pass --apply to execute):",
        f"  {plan.shell_preview}",
        "",
        "Recommended ~/.ssh/config hybrid transition block:",
        plan.ssh_config_snippet.rstrip(),
        "",
        "Notes:",
    ]
    for note in plan.notes:
        lines.append(f"  - {note}")
    return "\n".join(lines)
