from __future__ import annotations

import os
import re
import socket
import stat
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from post_quantum_check.auditors.system import CommandRunner, default_command_runner
from post_quantum_check.models import (
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
)

_SSH_KEY_BITS_RE = re.compile(r"^(\d+)\s+")
_CONFIG_LINE_RE = re.compile(r"^\s*([A-Za-z0-9]+)\s+(.+?)\s*$")
_PQC_KEX_MARKERS = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256")
_LEGACY_PQ_KEX_MARKERS = (
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
_WEAK_SSH_CIPHER_TOKENS = ("cbc", "3des", "arcfour", "blowfish", "cast128")


@dataclass(frozen=True)
class SshHostProbeResult:
    """Result of inspecting a remote SSH server banner and KEXINIT packet."""

    host: str
    port: int
    connected: bool
    banner: str | None = None
    kex_algorithms: tuple[str, ...] = ()
    host_key_algorithms: tuple[str, ...] = ()
    ciphers_c2s: tuple[str, ...] = ()
    error: str | None = None


SshHostProber = Callable[[str, int, float], SshHostProbeResult]


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Connection closed while reading SSH packet")
        buf.extend(chunk)
    return bytes(buf)


def _read_name_list(payload: bytes, offset: int) -> tuple[tuple[str, ...], int]:
    if offset + 4 > len(payload):
        raise ValueError("Truncated SSH name-list length")
    length = struct.unpack(">I", payload[offset : offset + 4])[0]
    offset += 4
    if offset + length > len(payload):
        raise ValueError("Truncated SSH name-list body")
    raw = payload[offset : offset + length].decode("ascii", errors="replace")
    items = tuple(item.strip() for item in raw.split(",") if item.strip())
    return items, offset + length


def parse_ssh_kexinit_payload(
    payload: bytes,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Parse RFC 4253 SSH_MSG_KEXINIT payload into ``(kex, host_keys, ciphers_c2s)``."""
    if len(payload) < 17 or payload[0] != 20:
        raise ValueError("Not a valid SSH_MSG_KEXINIT payload")
    offset = 17  # 1 byte msg type (20) + 16 bytes cookie
    kex, offset = _read_name_list(payload, offset)
    host_keys, offset = _read_name_list(payload, offset)
    ciphers_c2s, _ = _read_name_list(payload, offset)
    return kex, host_keys, ciphers_c2s


def probe_ssh_host(
    host: str, port: int = 22, timeout: float = 5.0
) -> SshHostProbeResult:
    """Read-only SSH banner and KEXINIT probe with zero authentication attempts."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner_bytes = bytearray()
            while len(banner_bytes) < 256:
                ch = sock.recv(1)
                if not ch:
                    break
                banner_bytes.extend(ch)
                if banner_bytes.endswith(b"\n"):
                    break
            banner = banner_bytes.decode("ascii", errors="replace").strip()
            if not banner.startswith("SSH-"):
                return SshHostProbeResult(
                    host=host,
                    port=port,
                    connected=False,
                    error="Remote host did not send a valid SSH banner",
                )
            sock.sendall(b"SSH-2.0-post_quantum_check\r\n")
            header = _read_exact(sock, 5)
            pkt_len = struct.unpack(">I", header[:4])[0]
            pad_len = header[4]
            if pkt_len < 2 or pkt_len > 65536:
                return SshHostProbeResult(
                    host=host,
                    port=port,
                    connected=True,
                    banner=banner,
                    error="Unexpected SSH packet size",
                )
            body = _read_exact(sock, pkt_len - 1)
            payload = body[: max(0, len(body) - pad_len)]
            kex, host_keys, ciphers_c2s = parse_ssh_kexinit_payload(payload)
            return SshHostProbeResult(
                host=host,
                port=port,
                connected=True,
                banner=banner,
                kex_algorithms=kex,
                host_key_algorithms=host_keys,
                ciphers_c2s=ciphers_c2s,
            )
    except (OSError, EOFError, ValueError) as exc:
        return SshHostProbeResult(
            host=host,
            port=port,
            connected=False,
            error=str(exc),
        )


def _inspect_public_key_bits(pub_path: Path, runner: CommandRunner) -> int | None:
    res = runner(["ssh-keygen", "-l", "-f", str(pub_path)], 3.0)
    if res and res.returncode == 0:
        match = _SSH_KEY_BITS_RE.match(res.stdout.strip())
        if match:
            return int(match.group(1))
    return None


def _audit_local_keys(
    ssh_dir: Path,
    runner: CommandRunner,
    findings: list[Finding],
    assets: list[CryptoAsset],
) -> None:
    if not ssh_dir.exists() or not ssh_dir.is_dir():
        findings.append(
            Finding(
                id="SSH-DIR-MISSING",
                title="Local SSH directory not found",
                category="ssh",
                severity=Severity.INFO,
                status=CheckStatus.SKIP,
                urgency=Urgency.HYGIENE,
                target=str(ssh_dir),
                message=f"Directory {ssh_dir} does not exist yet.",
                remediation="Run `post-quantum-check ssh-keygen` to generate a modern SSH key and hardened config.",
            )
        )
        return

    pub_files = sorted(ssh_dir.glob("*.pub"))
    if not pub_files:
        findings.append(
            Finding(
                id="SSH-KEYS-NONE",
                title="No SSH public keys found in ~/.ssh",
                category="ssh",
                severity=Severity.INFO,
                status=CheckStatus.SKIP,
                urgency=Urgency.HYGIENE,
                target=str(ssh_dir),
                message=f"No *.pub keys found under {ssh_dir}.",
                remediation="Run `post-quantum-check ssh-keygen` to preview safe key creation commands (dry-run by default).",
            )
        )
        return

    for pub_path in pub_files:
        try:
            first_line = pub_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except OSError:
            continue
        if not first_line:
            continue
        parts = first_line[0].strip().split()
        if not parts:
            continue
        key_type = parts[0]
        bits = _inspect_public_key_bits(pub_path, runner)
        is_pq_hybrid = "mldsa" in key_type.lower()

        assets.append(
            CryptoAsset(
                name=f"{key_type} ({bits} bit)" if bits else key_type,
                asset_type="key",
                primitive="ssh-auth-key",
                location=str(pub_path),
                quantum_safe=is_pq_hybrid,
                hybrid=is_pq_hybrid,
                recommended_replacement=(
                    None
                    if is_pq_hybrid or "ed25519" in key_type
                    else "ssh-ed25519 or ssh-mldsa44-ed25519@openssh.com"
                ),
            )
        )

        if key_type == "ssh-dss":
            findings.append(
                Finding(
                    id="SSH-KEY-DSA",
                    title=f"Deprecated DSA SSH key detected ({pub_path.name})",
                    category="ssh",
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    urgency=Urgency.HNDL_IMMEDIATE,
                    target=str(pub_path),
                    location=str(pub_path),
                    algorithm="ssh-dss",
                    message=f"{pub_path.name} uses removed/broken DSA cryptography.",
                    remediation="Replace immediately with `post-quantum-check ssh-keygen --mode ed25519` or `--mode hybrid`.",
                )
            )
        elif key_type == "ssh-rsa":
            if bits is not None and bits < 2048:
                sev = Severity.CRITICAL
                status = CheckStatus.FAIL
            elif bits is not None and bits < 3072:
                sev = Severity.HIGH
                status = CheckStatus.FAIL
            else:
                sev = Severity.MEDIUM
                status = CheckStatus.WARN
            findings.append(
                Finding(
                    id="SSH-KEY-RSA",
                    title=f"Legacy RSA SSH key detected ({pub_path.name})",
                    category="ssh",
                    severity=sev,
                    status=status,
                    urgency=Urgency.TRANSITION_SOON,
                    target=str(pub_path),
                    location=str(pub_path),
                    algorithm=f"ssh-rsa-{bits}" if bits else "ssh-rsa",
                    message=(
                        f"{pub_path.name} uses classical RSA"
                        + (f" ({bits} bits)." if bits else ".")
                    ),
                    remediation=(
                        "Migrate to Ed25519 (`ssh-keygen -t ed25519`) for universal compatibility "
                        "or hybrid `mldsa44-ed25519` on OpenSSH 10.4+ servers."
                    ),
                )
            )
        elif is_pq_hybrid:
            findings.append(
                Finding(
                    id="SSH-KEY-PQC",
                    title=f"Hybrid post-quantum SSH key detected ({pub_path.name})",
                    category="ssh",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=str(pub_path),
                    location=str(pub_path),
                    algorithm=key_type,
                    message=f"{pub_path.name} uses hybrid post-quantum key type {key_type}.",
                    remediation="None required.",
                )
            )
        elif "ed25519" in key_type:
            findings.append(
                Finding(
                    id="SSH-KEY-ED25519",
                    title=f"Modern Ed25519 SSH key detected ({pub_path.name})",
                    category="ssh",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=str(pub_path),
                    location=str(pub_path),
                    algorithm=key_type,
                    message=(
                        f"{pub_path.name} uses {key_type}. Ensure OpenSSH 10.0+ hybrid "
                        "mlkem768x25519-sha256 KEX protects session confidentiality."
                    ),
                    remediation="Adopt `mldsa44-ed25519` keys once your SSH servers and Git hosts support OpenSSH 10.4+.",
                )
            )
        else:
            findings.append(
                Finding(
                    id="SSH-KEY-ECDSA",
                    title=f"Classical ECDSA SSH key detected ({pub_path.name})",
                    category="ssh",
                    severity=Severity.LOW,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=str(pub_path),
                    location=str(pub_path),
                    algorithm=key_type,
                    message=f"{pub_path.name} uses classical {key_type}.",
                    remediation="Prefer Ed25519 or hybrid `mldsa44-ed25519` on OpenSSH 10.4+.",
                )
            )

        # Check paired private key permissions on POSIX without reading contents
        priv_path = pub_path.with_suffix("")
        if os.name == "posix" and priv_path.exists() and priv_path.is_file():
            try:
                mode = stat.S_IMODE(priv_path.stat().st_mode)
            except OSError:
                continue
            if mode & 0o077:
                findings.append(
                    Finding(
                        id="SSH-KEY-PERMS",
                        title=f"Overly permissive SSH private key permissions ({priv_path.name})",
                        category="ssh",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        urgency=Urgency.HYGIENE,
                        target=str(priv_path),
                        location=str(priv_path),
                        message=f"{priv_path.name} has mode {oct(mode)} instead of 0o600.",
                        remediation=f"Restrict permissions immediately with `chmod 600 {priv_path}`.",
                    )
                )


def _audit_ssh_config_file(
    cfg_path: Path,
    label: str,
    findings: list[Finding],
) -> None:
    if not cfg_path.exists() or not cfg_path.is_file():
        return
    try:
        lines = cfg_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return

    kex_values: list[str] = []
    cipher_values: list[str] = []
    for raw_line in lines:
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped:
            continue
        match = _CONFIG_LINE_RE.match(stripped)
        if not match:
            continue
        directive = match.group(1).lower()
        val = match.group(2).strip()
        if directive == "kexalgorithms":
            kex_values.extend(
                item.lstrip("+^-").strip() for item in val.split(",") if item.strip()
            )
        elif directive == "ciphers":
            cipher_values.extend(
                item.lstrip("+^-").strip() for item in val.split(",") if item.strip()
            )

    if kex_values:
        has_mlkem = any(k in _PQC_KEX_MARKERS for k in kex_values)
        has_sntrup = any(k in _LEGACY_PQ_KEX_MARKERS for k in kex_values)
        if has_mlkem:
            findings.append(
                Finding(
                    id=f"SSH-{label.upper()}-KEX",
                    title=f"{label} explicitly enables hybrid ML-KEM key exchange",
                    category="ssh",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=str(cfg_path),
                    location=str(cfg_path),
                    algorithm="mlkem768x25519-sha256",
                    message=f"{cfg_path} configures hybrid post-quantum KexAlgorithms.",
                    remediation="None required.",
                )
            )
        elif has_sntrup:
            findings.append(
                Finding(
                    id=f"SSH-{label.upper()}-KEX",
                    title=f"{label} configures sntrup761 but omits mlkem768x25519-sha256",
                    category="ssh",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARN,
                    urgency=Urgency.TRANSITION_SOON,
                    target=str(cfg_path),
                    location=str(cfg_path),
                    algorithm="sntrup761x25519-sha512",
                    message=f"{cfg_path} specifies KexAlgorithms without mlkem768x25519-sha256.",
                    remediation="Prepend `mlkem768x25519-sha256` to KexAlgorithms.",
                )
            )
        else:
            findings.append(
                Finding(
                    id=f"SSH-{label.upper()}-KEX",
                    title=f"{label} pins classical-only KexAlgorithms",
                    category="ssh",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    urgency=Urgency.HNDL_IMMEDIATE,
                    target=str(cfg_path),
                    location=str(cfg_path),
                    algorithm=",".join(kex_values[:3]),
                    message=f"{cfg_path} overrides KexAlgorithms without any post-quantum hybrid KEX.",
                    remediation=(
                        "Update KexAlgorithms to "
                        "`mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`."
                    ),
                )
            )

    if cipher_values:
        weak_ciphers = [
            c
            for c in cipher_values
            if any(tok in c.lower() for tok in _WEAK_SSH_CIPHER_TOKENS)
        ]
        if weak_ciphers:
            findings.append(
                Finding(
                    id=f"SSH-{label.upper()}-CIPHERS",
                    title=f"{label} permits weak or non-AEAD SSH ciphers",
                    category="ssh",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    urgency=Urgency.HYGIENE,
                    target=str(cfg_path),
                    location=str(cfg_path),
                    algorithm=",".join(weak_ciphers),
                    message=f"Weak SSH ciphers configured in {cfg_path}: {', '.join(weak_ciphers)}.",
                    remediation="Restrict Ciphers to `aes256-gcm@openssh.com,chacha20-poly1305@openssh.com`.",
                )
            )
        elif "aes256-gcm@openssh.com" in cipher_values:
            findings.append(
                Finding(
                    id=f"SSH-{label.upper()}-CIPHERS",
                    title=f"{label} enforces AEAD AES-256-GCM SSH ciphers",
                    category="ssh",
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    urgency=Urgency.COMPLIANT,
                    target=str(cfg_path),
                    location=str(cfg_path),
                    algorithm="aes256-gcm@openssh.com",
                    message=f"{cfg_path} includes aes256-gcm@openssh.com with no weak CBC/legacy ciphers.",
                    remediation="None required.",
                )
            )


def evaluate_ssh_host_probe(
    result: SshHostProbeResult, profile: Profile = Profile.HYBRID
) -> tuple[list[Finding], list[CryptoAsset]]:
    """Evaluate a remote SSH host KEXINIT probe against the active policy."""
    target = f"{result.host}:{result.port}"
    findings: list[Finding] = []
    assets: list[CryptoAsset] = []

    if not result.connected:
        findings.append(
            Finding(
                id="SSH-HOST-CONNECT-FAIL",
                title="Unable to inspect remote SSH server",
                category="ssh",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HYGIENE,
                target=target,
                location=target,
                message=result.error or "SSH connection failed.",
                remediation="Verify SSH host, port, and firewall reachability.",
            )
        )
        return findings, assets

    has_mlkem = any(k in _PQC_KEX_MARKERS for k in result.kex_algorithms)
    has_sntrup = any(k in _LEGACY_PQ_KEX_MARKERS for k in result.kex_algorithms)
    has_aes256_gcm = "aes256-gcm@openssh.com" in result.ciphers_c2s

    assets.append(
        CryptoAsset(
            name=result.banner or f"SSH {target}",
            asset_type="protocol",
            primitive="ssh-server-kex",
            location=target,
            quantum_safe=has_mlkem or has_sntrup,
            hybrid=has_mlkem or has_sntrup,
            recommended_replacement=None if has_mlkem else "mlkem768x25519-sha256",
        )
    )

    if has_mlkem:
        findings.append(
            Finding(
                id="SSH-HOST-KEX",
                title="Remote SSH server advertises hybrid mlkem768x25519-sha256",
                category="ssh",
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                urgency=Urgency.COMPLIANT,
                target=target,
                location=target,
                algorithm="mlkem768x25519-sha256",
                message=f"Server ({result.banner}) advertises hybrid ML-KEM key exchange.",
                remediation="None required.",
            )
        )
    elif has_sntrup and profile == Profile.HYBRID:
        findings.append(
            Finding(
                id="SSH-HOST-KEX",
                title="Remote SSH server advertises sntrup761 hybrid KEX but lacks NIST ML-KEM",
                category="ssh",
                severity=Severity.MEDIUM,
                status=CheckStatus.WARN,
                urgency=Urgency.TRANSITION_SOON,
                target=target,
                location=target,
                algorithm="sntrup761x25519-sha512",
                message=f"Server ({result.banner}) supports sntrup761x25519-sha512 but not mlkem768x25519-sha256.",
                remediation="Upgrade remote sshd to OpenSSH 9.9+ (10.0+ recommended) for FIPS 203 mlkem768x25519-sha256.",
            )
        )
    else:
        findings.append(
            Finding(
                id="SSH-HOST-KEX",
                title="Remote SSH server does not advertise any post-quantum hybrid KEX",
                category="ssh",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HNDL_IMMEDIATE,
                target=target,
                location=target,
                algorithm=(
                    result.kex_algorithms[0] if result.kex_algorithms else "classical"
                ),
                message=(
                    f"Server ({result.banner}) only offers classical SSH key exchange; "
                    "recorded sessions are exposed to harvest-now, decrypt-later."
                ),
                remediation="Upgrade sshd to OpenSSH 10.0+ and enable `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`.",
            )
        )

    if not has_aes256_gcm:
        findings.append(
            Finding(
                id="SSH-HOST-CIPHER",
                title="Remote SSH server does not advertise aes256-gcm@openssh.com",
                category="ssh",
                severity=Severity.MEDIUM,
                status=CheckStatus.WARN,
                urgency=Urgency.HYGIENE,
                target=target,
                location=target,
                message=f"Server ({result.banner}) did not advertise aes256-gcm@openssh.com.",
                remediation="Enable `aes256-gcm@openssh.com` in sshd_config Ciphers.",
            )
        )

    return findings, assets


def audit_ssh(
    profile: Profile = Profile.HYBRID,
    *,
    ssh_dir: Path | None = None,
    sshd_config_path: Path | None = None,
    host: str | None = None,
    port: int = 22,
    timeout: float = 5.0,
    runner: CommandRunner | None = None,
    host_prober: SshHostProber | None = None,
) -> tuple[list[Finding], list[CryptoAsset]]:
    """Audit local SSH keys, client/server config, and optional remote SSH host KEX."""
    active_runner = default_command_runner if runner is None else runner
    active_ssh_dir = Path.home() / ".ssh" if ssh_dir is None else ssh_dir
    findings: list[Finding] = []
    assets: list[CryptoAsset] = []

    _audit_local_keys(active_ssh_dir, active_runner, findings, assets)
    _audit_ssh_config_file(active_ssh_dir / "config", "client", findings)

    server_cfg = (
        Path("/etc/ssh/sshd_config")
        if sshd_config_path is None and os.name == "posix"
        else sshd_config_path
    )
    if server_cfg is not None:
        _audit_ssh_config_file(server_cfg, "server", findings)

    if host is not None:
        prober = probe_ssh_host if host_prober is None else host_prober
        probe_res = prober(host, port, timeout)
        host_findings, host_assets = evaluate_ssh_host_probe(probe_res, profile=profile)
        findings.extend(host_findings)
        assets.extend(host_assets)

    return findings, assets
