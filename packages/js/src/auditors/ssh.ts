import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

import type { CryptoAsset, Finding, Profile } from "../models.js";
import { createFinding } from "../models.js";
import { getPolicy } from "../policy.js";

export interface SshHostProbeResult {
  host: string;
  port: number;
  connected: boolean;
  banner: string | null;
  kex_algorithms: readonly string[];
  ciphers_c2s: readonly string[];
  error?: string;
}

export type SshHostProber = (
  host: string,
  port: number,
  timeoutMs: number,
) => Promise<SshHostProbeResult>;

function readNameList(
  buf: Buffer,
  offset: number,
): { names: string[]; nextOffset: number } | null {
  if (offset + 4 > buf.length) {
    return null;
  }
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (end > buf.length) {
    return null;
  }
  const raw = buf.subarray(start, end).toString("ascii");
  return {
    names: raw ? raw.split(",") : [],
    nextOffset: end,
  };
}

export function parseSshKexInitPayload(payload: Buffer): {
  kex_algorithms: string[];
  ciphers_c2s: string[];
} | null {
  // RFC 4253 Section 7.1: byte SSH_MSG_KEXINIT (20) + 16-byte cookie + 10 name-lists
  if (payload.length < 17 || payload[0] !== 20) {
    return null;
  }
  let offset = 17;
  const kex = readNameList(payload, offset);
  if (!kex) return null;
  offset = kex.nextOffset;

  const hostKeys = readNameList(payload, offset);
  if (!hostKeys) return null;
  offset = hostKeys.nextOffset;

  const ciphersC2S = readNameList(payload, offset);
  if (!ciphersC2S) return null;

  return {
    kex_algorithms: kex.names,
    ciphers_c2s: ciphersC2S.names,
  };
}

export function probeSshHost(
  host: string,
  port = 22,
  timeoutMs = 5000,
): Promise<SshHostProbeResult> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let banner: string | null = null;
    let settled = false;

    const finish = (res: SshHostProbeResult): void => {
      if (!settled) {
        settled = true;
        socket.destroy();
        resolve(res);
      }
    };

    const socket = net.createConnection({ host, port }, () => {
      socket.write("SSH-2.0-post-quantum-check_0.1\r\n");
    });

    socket.setTimeout(timeoutMs, () => {
      finish({
        host,
        port,
        connected: false,
        banner,
        kex_algorithms: [],
        ciphers_c2s: [],
        error: `SSH probe timed out after ${timeoutMs}ms`,
      });
    });

    socket.on("error", (err) => {
      finish({
        host,
        port,
        connected: false,
        banner,
        kex_algorithms: [],
        ciphers_c2s: [],
        error: err.message,
      });
    });

    socket.on("data", (data) => {
      chunks.push(data);
      const buf = Buffer.concat(chunks);
      const nlIdx = buf.indexOf("\n");
      if (nlIdx < 0) return;

      if (!banner) {
        banner = buf.subarray(0, nlIdx).toString("ascii").trim();
      }
      const pktStart = nlIdx + 1;
      if (buf.length < pktStart + 5) return;

      const pktLen = buf.readUInt32BE(pktStart);
      const padLen = buf[pktStart + 4] ?? 0;
      if (buf.length < pktStart + 4 + pktLen) return;

      const payloadLen = pktLen - padLen - 1;
      const payload = buf.subarray(pktStart + 5, pktStart + 5 + payloadLen);
      const parsed = parseSshKexInitPayload(payload);
      finish({
        host,
        port,
        connected: true,
        banner,
        kex_algorithms: parsed?.kex_algorithms ?? [],
        ciphers_c2s: parsed?.ciphers_c2s ?? [],
      });
    });
  });
}

export function evaluateSshHostProbe(
  result: SshHostProbeResult,
  profile: Profile = "hybrid",
): { findings: Finding[]; assets: CryptoAsset[] } {
  const target = `${result.host}:${result.port}`;
  const policy = getPolicy(profile);
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  if (!result.connected) {
    findings.push(
      createFinding({
        id: "SSH-HOST-UNREACHABLE",
        title: `Could not probe SSH server ${target}`,
        category: "ssh",
        severity: "medium",
        status: "fail",
        urgency: "hygiene",
        target,
        location: target,
        message: result.error ?? "SSH connection failed.",
        remediation: "Verify SSH host reachability and port.",
      }),
    );
    return { findings, assets };
  }

  const matchedHybrid = result.kex_algorithms.find((k) =>
    policy.preferred_ssh_kex.includes(k),
  );
  assets.push({
    name: matchedHybrid ?? result.kex_algorithms[0] ?? "ssh-kex",
    asset_type: "ssh-endpoint",
    primitive: "ssh-kex",
    location: target,
    quantum_safe: Boolean(matchedHybrid),
    hybrid: Boolean(matchedHybrid),
    recommended_replacement: matchedHybrid ? null : "mlkem768x25519-sha256",
  });

  if (matchedHybrid) {
    findings.push(
      createFinding({
        id: "SSH-HOST-HYBRID-KEX",
        title: `SSH server advertises hybrid post-quantum KEX (${matchedHybrid})`,
        category: "ssh",
        severity: "info",
        status: "pass",
        urgency: "compliant",
        target,
        location: target,
        algorithm: matchedHybrid,
        message: `Server (${result.banner ?? "SSH"}) advertises ${matchedHybrid}.`,
        remediation: "None required.",
      }),
    );
  } else {
    findings.push(
      createFinding({
        id: "SSH-HOST-CLASSICAL-KEX",
        title: "SSH server does not advertise hybrid post-quantum KEX",
        category: "ssh",
        severity: "high",
        status: "fail",
        urgency: "hndl_immediate",
        target,
        location: target,
        algorithm: result.kex_algorithms[0] ?? "classical",
        message: `Server (${result.banner ?? "SSH"}) omitted mlkem768x25519-sha256 from KEXINIT.`,
        remediation:
          "Upgrade OpenSSH server to 10.0+ and configure `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`.",
      }),
    );
  }

  const hasAes256Gcm = result.ciphers_c2s.includes("aes256-gcm@openssh.com");
  findings.push(
    createFinding({
      id: hasAes256Gcm ? "SSH-HOST-AES256-GCM" : "SSH-HOST-NO-AES256-GCM",
      title: hasAes256Gcm
        ? "SSH server advertises aes256-gcm@openssh.com"
        : "SSH server omits aes256-gcm@openssh.com",
      category: "ssh",
      severity: hasAes256Gcm ? "info" : "medium",
      status: hasAes256Gcm ? "pass" : "warn",
      urgency: hasAes256Gcm ? "compliant" : "hygiene",
      target,
      location: target,
      algorithm: hasAes256Gcm ? "aes256-gcm@openssh.com" : "other",
      message: hasAes256Gcm
        ? "Server advertises 256-bit AEAD cipher aes256-gcm@openssh.com."
        : "Server did not advertise aes256-gcm@openssh.com.",
      remediation: hasAes256Gcm
        ? "None required."
        : "Enable `aes256-gcm@openssh.com` in sshd_config Ciphers.",
    }),
  );

  return { findings, assets };
}

function auditLocalKeys(
  sshDir: string,
  findings: Finding[],
  assets: CryptoAsset[],
): void {
  if (!fs.existsSync(sshDir)) {
    return;
  }
  const entries = fs.readdirSync(sshDir).filter((f) => f.endsWith(".pub"));
  for (const fname of entries.sort()) {
    const full = path.join(sshDir, fname);
    let firstToken: string;
    try {
      const content = fs.readFileSync(full, "utf8").trim();
      firstToken = content.split(/\s+/)[0] ?? "";
    } catch {
      continue;
    }

    const isHybridPqc =
      firstToken.includes("mldsa") || firstToken.includes("pq");
    const isLegacyBroken = firstToken === "ssh-dss" || firstToken === "ssh-rsa";
    const isEd25519 = firstToken.includes("ed25519");

    assets.push({
      name: `${fname} (${firstToken || "unknown"})`,
      asset_type: "ssh-key",
      primitive: "ssh-signature",
      location: full,
      quantum_safe: isHybridPqc,
      hybrid: isHybridPqc,
      recommended_replacement: isHybridPqc
        ? null
        : "ssh-mldsa44-ed25519@openssh.com (OpenSSH 10.4+) or ssh-ed25519",
    });

    if (isHybridPqc) {
      findings.push(
        createFinding({
          id: "SSH-KEY-HYBRID-PQC",
          title: `Hybrid post-quantum SSH public key found (${fname})`,
          category: "ssh",
          severity: "info",
          status: "pass",
          urgency: "compliant",
          target: fname,
          location: full,
          algorithm: firstToken,
          message: `Key ${fname} uses hybrid post-quantum algorithm ${firstToken}.`,
          remediation: "None required.",
        }),
      );
    } else if (isLegacyBroken) {
      findings.push(
        createFinding({
          id: firstToken === "ssh-dss" ? "SSH-KEY-DSA" : "SSH-KEY-RSA",
          title: `Legacy SSH public key algorithm ${firstToken} (${fname})`,
          category: "ssh",
          severity: firstToken === "ssh-dss" ? "critical" : "high",
          status: "fail",
          urgency: "transition_soon",
          target: fname,
          location: full,
          algorithm: firstToken,
          message: `Public key ${fname} uses legacy ${firstToken}.`,
          remediation:
            "Generate a replacement key using `post-quantum-check ssh-keygen` (hybrid ML-DSA+Ed25519 on OpenSSH 10.4+ or Ed25519).",
        }),
      );
    } else if (isEd25519) {
      findings.push(
        createFinding({
          id: "SSH-KEY-ED25519",
          title: `Modern classical Ed25519 SSH key found (${fname})`,
          category: "ssh",
          severity: "info",
          status: "pass",
          urgency: "compliant",
          target: fname,
          location: full,
          algorithm: firstToken,
          message: `Key ${fname} uses ${firstToken} (strong classical key; pair with mlkem768x25519-sha256 KEX).`,
          remediation:
            "Adopt hybrid mldsa44-ed25519 keys as Git hosts and OpenSSH 10.4+ servers enable support.",
        }),
      );
    }
  }
}

function auditSshConfigFile(configPath: string, findings: Finding[]): void {
  if (!fs.existsSync(configPath)) {
    return;
  }
  let text: string;
  try {
    text = fs.readFileSync(configPath, "utf8");
  } catch {
    return;
  }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (
      /^KexAlgorithms\b/i.test(line) &&
      !line.toLowerCase().includes("mlkem") &&
      !line.toLowerCase().includes("sntrup")
    ) {
      findings.push(
        createFinding({
          id: "SSH-CONFIG-CLASSICAL-KEX",
          title: "Explicit SSH KexAlgorithms omits hybrid post-quantum KEX",
          category: "ssh",
          severity: "high",
          status: "fail",
          urgency: "hndl_immediate",
          target: configPath,
          location: configPath,
          algorithm: line,
          message: `SSH config ${configPath} restricts KexAlgorithms without mlkem768x25519-sha256.`,
          remediation:
            "Prepend `mlkem768x25519-sha256` to KexAlgorithms in SSH config.",
        }),
      );
    }
  }
}

export async function auditSsh(options?: {
  profile?: Profile;
  sshDir?: string;
  host?: string | null;
  port?: number;
  timeoutMs?: number;
  hostProber?: SshHostProber;
}): Promise<{ findings: Finding[]; assets: CryptoAsset[] }> {
  const profile = options?.profile ?? "hybrid";
  const sshDir = options?.sshDir ?? path.join(os.homedir(), ".ssh");
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  auditLocalKeys(sshDir, findings, assets);
  auditSshConfigFile(path.join(sshDir, "config"), findings);

  if (options?.host) {
    const prober = options.hostProber ?? probeSshHost;
    const probe = await prober(
      options.host,
      options.port ?? 22,
      options.timeoutMs ?? 5000,
    );
    const evaluated = evaluateSshHostProbe(probe, profile);
    findings.push(...evaluated.findings);
    assets.push(...evaluated.assets);
  }

  return { findings, assets };
}
