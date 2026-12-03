import { spawnSync } from "node:child_process";
import * as crypto from "node:crypto";

import type { CryptoAsset, Finding, Profile } from "../models.js";
import { createFinding } from "../models.js";
import { getPolicy, parseSemver, versionAtLeast } from "../policy.js";

export interface CommandResult {
  returncode: number;
  stdout: string;
  stderr: string;
}

export type CommandRunner = (
  argv: readonly string[],
  timeoutMs?: number,
) => CommandResult | null;

export function defaultCommandRunner(
  argv: readonly string[],
  timeoutMs = 5000,
): CommandResult | null {
  const [cmd, ...args] = argv;
  if (!cmd) {
    return null;
  }
  const proc = spawnSync(cmd, args, {
    encoding: "utf8",
    timeout: timeoutMs,
    windowsHide: true,
  });
  if (proc.error) {
    return null;
  }
  return {
    returncode: proc.status ?? 1,
    stdout: proc.stdout ?? "",
    stderr: proc.stderr ?? "",
  };
}

export function probeNodeNativePqc(): boolean {
  try {
    // Node.js 24.7+ supports ml-kem-768 and ml-dsa-65 in node:crypto
    const gen = crypto.generateKeyPairSync as unknown as (
      type: string,
    ) => unknown;
    gen("ml-kem-768");
    return true;
  } catch {
    return false;
  }
}

export function auditSystem(
  profile: Profile = "hybrid",
  options?: {
    runner?: CommandRunner;
    nodeVersion?: string;
    nodeNativePqc?: boolean;
  },
): { findings: Finding[]; assets: CryptoAsset[] } {
  const runner = options?.runner ?? defaultCommandRunner;
  const policy = getPolicy(profile);
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  // 1. Local Node.js runtime + native ML-KEM / ML-DSA capability
  const nodeVerRaw = options?.nodeVersion ?? process.version;
  const nodeVer = parseSemver(nodeVerRaw);
  const nodeVerOk = versionAtLeast(nodeVer, policy.min_node_pqc);
  const nativePqc = options?.nodeNativePqc ?? probeNodeNativePqc();
  const nodeOk = nodeVerOk && nativePqc;
  assets.push({
    name: `Node.js ${nodeVerRaw}`,
    asset_type: "runtime",
    primitive: "node:crypto",
    location: "runtime:node",
    quantum_safe: nodeOk,
    hybrid: nodeOk,
    recommended_replacement: nodeOk ? null : "Node.js 24.7+ or 26+",
  });
  findings.push(
    createFinding({
      id: "SYS-NODE-PQC",
      title: nodeOk
        ? "Node.js runtime supports native ML-KEM and ML-DSA"
        : "Node.js runtime predates native ML-KEM and ML-DSA",
      category: "system",
      severity: nodeOk ? "info" : "medium",
      status: nodeOk ? "pass" : "warn",
      urgency: nodeOk ? "compliant" : "transition_soon",
      target: "runtime:node",
      location: "runtime:node",
      algorithm: `node ${nodeVerRaw}`,
      message: nodeOk
        ? `Node.js ${nodeVerRaw} supports native node:crypto FIPS 203 ML-KEM and FIPS 204 ML-DSA.`
        : `Node.js ${nodeVerRaw} lacks native node:crypto ML-KEM/ML-DSA (requires Node 24.7+ / OpenSSL 3.5+).`,
      remediation: nodeOk
        ? "None required."
        : "Upgrade Node.js to 24.7+ LTS or 26+ for native ML-KEM, ML-DSA, and X25519MLKEM768 TLS.",
    }),
  );

  // 2. OpenSSL CLI + TLS hybrid groups
  const osslVer = runner(["openssl", "version"]);
  if (osslVer && osslVer.returncode === 0) {
    const verLine = osslVer.stdout.trim();
    const sem = parseSemver(verLine);
    const osslOk =
      verLine.toLowerCase().includes("openssl") &&
      versionAtLeast(sem, policy.min_openssl);
    const groupsRes = runner(["openssl", "list", "-kem-algorithms"]);
    const hasHybridGroup =
      osslOk || (groupsRes?.stdout.toUpperCase().includes("MLKEM") ?? false);

    assets.push({
      name: verLine || "openssl",
      asset_type: "runtime",
      primitive: "openssl-tls",
      location: "system:openssl",
      quantum_safe: hasHybridGroup,
      hybrid: hasHybridGroup,
      recommended_replacement: hasHybridGroup ? null : "OpenSSL 3.5+",
    });
    findings.push(
      createFinding({
        id: "SYS-OPENSSL-VERSION",
        title: hasHybridGroup
          ? "OpenSSL supports native ML-KEM, ML-DSA, and X25519MLKEM768"
          : "OpenSSL predates native FIPS 203/204 support (3.5+)",
        category: "system",
        severity: hasHybridGroup ? "info" : "high",
        status: hasHybridGroup ? "pass" : "fail",
        urgency: hasHybridGroup ? "compliant" : "hndl_immediate",
        target: "system:openssl",
        location: "system:openssl",
        algorithm: verLine,
        message: `Detected ${verLine}.`,
        remediation: hasHybridGroup
          ? "None required."
          : "Upgrade to OpenSSL 3.5+ (Homebrew openssl@3 on macOS, Ubuntu 25.10+/26.04+, Debian Trixie, Alpine 3.22+).",
      }),
    );
  } else {
    findings.push(
      createFinding({
        id: "SYS-OPENSSL-MISSING",
        title: "OpenSSL CLI not found in PATH",
        category: "system",
        severity: "low",
        status: "skip",
        urgency: "hygiene",
        target: "system:openssl",
        message: "OpenSSL binary was not detected in PATH.",
        remediation:
          "Install OpenSSL 3.5+ to probe live TLS hybrid groups and test ML-KEM/ML-DSA locally.",
      }),
    );
  }

  // 3. OpenSSH + mlkem768x25519-sha256
  const sshVer = runner(["ssh", "-V"]);
  if (sshVer && sshVer.returncode === 0) {
    const raw = `${sshVer.stderr} ${sshVer.stdout}`.trim();
    const match = raw.match(/OpenSSH[_-]?(\d+\.\d+)/i);
    const sem = parseSemver(match?.[1] ?? raw);
    const kexRes = runner(["ssh", "-Q", "kex"]);
    const kexList = kexRes?.stdout ?? "";
    const hasHybridKex = kexList.includes("mlkem768x25519-sha256");
    const sshOk = versionAtLeast(sem, policy.min_openssh) && hasHybridKex;

    assets.push({
      name: raw.split("\n")[0] ?? "openssh",
      asset_type: "runtime",
      primitive: "ssh-kex",
      location: "system:openssh",
      quantum_safe: sshOk,
      hybrid: hasHybridKex,
      recommended_replacement: sshOk
        ? null
        : "OpenSSH 10.0+ (mlkem768x25519-sha256)",
    });
    findings.push(
      createFinding({
        id: "SYS-OPENSSH-HYBRID-KEX",
        title: sshOk
          ? "OpenSSH supports hybrid mlkem768x25519-sha256 key exchange"
          : "OpenSSH predates hybrid mlkem768x25519-sha256 key exchange",
        category: "system",
        severity: sshOk ? "info" : "high",
        status: sshOk ? "pass" : "fail",
        urgency: sshOk ? "compliant" : "hndl_immediate",
        target: "system:openssh",
        location: "system:openssh",
        algorithm: hasHybridKex ? "mlkem768x25519-sha256" : "classical-ssh",
        message: `Detected ${raw.split("\n")[0] ?? "ssh"}.`,
        remediation: sshOk
          ? "None required."
          : "Upgrade to OpenSSH 10.0+ (macOS Homebrew openssh, Linux distro upgrade, or Win32-OpenSSH 10+).",
      }),
    );
  }

  // 4. Optional Go toolchain check
  const goVer = runner(["go", "version"]);
  if (goVer && goVer.returncode === 0) {
    const raw = goVer.stdout.trim();
    const sem = parseSemver(raw);
    const goOk = versionAtLeast(sem, policy.min_go_pqc);
    assets.push({
      name: raw,
      asset_type: "runtime",
      primitive: "go-tls",
      location: "runtime:go",
      quantum_safe: goOk,
      hybrid: goOk,
      recommended_replacement: goOk ? null : "Go 1.24+",
    });
    findings.push(
      createFinding({
        id: "SYS-GO-PQC",
        title: goOk
          ? "Go toolchain enables X25519MLKEM768 TLS by default"
          : "Go toolchain predates Go 1.24 X25519MLKEM768 TLS",
        category: "system",
        severity: goOk ? "info" : "medium",
        status: goOk ? "pass" : "warn",
        urgency: goOk ? "compliant" : "hndl_immediate",
        target: "runtime:go",
        location: "runtime:go",
        algorithm: raw,
        message: `Detected ${raw}.`,
        remediation: goOk
          ? "None required."
          : "Upgrade Go to 1.24+ for crypto/mlkem and automatic X25519MLKEM768 TLS.",
      }),
    );
  }

  return { findings, assets };
}
