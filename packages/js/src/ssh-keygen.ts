import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import type { CommandRunner } from "./auditors/system.js";
import { defaultCommandRunner } from "./auditors/system.js";

export const HARDENED_SSH_CONFIG_BLOCK = `# Post-Quantum Check (post-quantum-check) hybrid SSH client hardening
Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
    Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com,ssh-ed25519,sk-ssh-ed25519@openssh.com
`;

export const HARDENED_SSHD_DROPIN = `# /etc/ssh/sshd_config.d/90-pqc-hybrid.conf
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
`;

export type SshKeygenMode = "auto" | "hybrid" | "ed25519";

export interface SshKeygenPlan {
  os_platform: string;
  key_type: string;
  key_path: string;
  comment: string;
  supports_hybrid_key: boolean;
  command: readonly string[];
  config_snippet: string;
}

export function detectHybridKeySupport(
  runner: CommandRunner = defaultCommandRunner,
): boolean {
  const res = runner(["ssh", "-Q", "key"]);
  if (!res || res.returncode !== 0) {
    return false;
  }
  return res.stdout.includes("ssh-mldsa44-ed25519@openssh.com");
}

export function buildSshKeygenPlan(options?: {
  mode?: SshKeygenMode;
  keyPath?: string;
  comment?: string;
  runner?: CommandRunner;
}): SshKeygenPlan {
  const mode = options?.mode ?? "auto";
  const comment = options?.comment ?? "post-quantum-check";
  const supportsHybrid = detectHybridKeySupport(options?.runner);

  let keyType: string;
  let defaultName: string;
  if (mode === "hybrid" || (mode === "auto" && supportsHybrid)) {
    keyType = "mldsa44-ed25519";
    defaultName = "id_mldsa44_ed25519";
  } else {
    keyType = "ed25519";
    defaultName = "id_ed25519_pqc";
  }

  const keyPath =
    options?.keyPath ?? path.join(os.homedir(), ".ssh", defaultName);
  const command = [
    "ssh-keygen",
    "-t",
    keyType,
    "-a",
    "100",
    "-f",
    keyPath,
    "-C",
    comment,
  ];

  return {
    os_platform: process.platform,
    key_type: keyType,
    key_path: keyPath,
    comment,
    supports_hybrid_key: supportsHybrid,
    command,
    config_snippet: HARDENED_SSH_CONFIG_BLOCK,
  };
}

export function applySshKeygenPlan(
  plan: SshKeygenPlan,
  options?: { force?: boolean; runner?: CommandRunner },
): string {
  const force = options?.force ?? false;
  if (fs.existsSync(plan.key_path) && !force) {
    throw new Error(
      `Refusing to overwrite existing SSH key at ${plan.key_path} without --force.`,
    );
  }
  fs.mkdirSync(path.dirname(plan.key_path), { recursive: true, mode: 0o700 });
  const runner = options?.runner ?? defaultCommandRunner;
  const cmd = [...plan.command, "-N", ""];
  const res = runner(cmd, 15000);
  if (!res || res.returncode !== 0) {
    throw new Error(
      `ssh-keygen failed: ${res?.stderr.trim() || "command not found"}`,
    );
  }
  return plan.key_path;
}

export function renderSshKeygenPlan(plan: SshKeygenPlan): string {
  return [
    `Post-Quantum Check SSH keygen plan (${plan.os_platform})`,
    `Key type         : ${plan.key_type}`,
    `Hybrid PQC ready : ${plan.supports_hybrid_key ? "yes (OpenSSH 10.4+)" : "no (falling back to ed25519)"}`,
    `Target key path  : ${plan.key_path}`,
    `Command          : ${plan.command.join(" ")}`,
    "",
    "Dry-run only. Re-run with --apply to create the keypair.",
    "",
    "Recommended ~/.ssh/config hardening:",
    plan.config_snippet.trimEnd(),
  ].join("\n");
}
