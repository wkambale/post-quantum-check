import * as fs from "node:fs";
import * as net from "node:net";
import * as tls from "node:tls";

import type { CryptoAsset, Finding, Profile } from "../models.js";
import { createFinding } from "../models.js";
import { getPolicy } from "../policy.js";
import type { CommandRunner } from "./system.js";
import { defaultCommandRunner } from "./system.js";

export interface TlsProbeResult {
  host: string;
  port: number;
  connected: boolean;
  protocol: string | null;
  cipher: string | null;
  key_exchange_group: string | null;
  probe_method: "openssl" | "node-tls";
  error?: string;
}

export type TlsProber = (
  host: string,
  port: number,
  timeoutMs: number,
  caFile: string | null,
) => Promise<TlsProbeResult>;

const PROTOCOL_RE = /(?:Protocol\s*:\s*|New,\s*)(TLSv\d(?:\.\d)?|SSLv\d)/i;
const CIPHER_RE =
  /(?:Cipher(?:\s+is\s+|\s*:\s*)|Ciphersuite\s*:\s*)([A-Za-z0-9_-]+)/i;
const GROUP_RE =
  /(?:Negotiated TLS1\.3 group|Server Temp Key|Peer temp key)\s*:\s*(?:[^,\n]*?,\s*)?([A-Za-z0-9_.-]+)/i;

export function parseHostTarget(raw: string): { host: string; port: number } {
  let cleaned = raw.trim();
  if (cleaned.includes("://")) {
    const parsed = new URL(cleaned);
    return {
      host: parsed.hostname,
      port: parsed.port ? Number.parseInt(parsed.port, 10) : 443,
    };
  }
  cleaned = cleaned.split("/")[0] ?? cleaned;
  const colonIdx = cleaned.lastIndexOf(":");
  if (colonIdx > 0 && !cleaned.endsWith("]")) {
    const portPart = cleaned.slice(colonIdx + 1);
    if (/^\d+$/.test(portPart)) {
      return {
        host: cleaned.slice(0, colonIdx),
        port: Number.parseInt(portPart, 10),
      };
    }
  }
  return { host: cleaned, port: 443 };
}

export function parseOpenSslSClientOutput(text: string): {
  protocol: string | null;
  cipher: string | null;
  key_exchange_group: string | null;
} {
  const protoMatch = text.match(PROTOCOL_RE);
  const protocol = protoMatch?.[1] ?? null;

  let cipher: string | null = null;
  for (const match of text.matchAll(new RegExp(CIPHER_RE.source, "gi"))) {
    const candidate = match[1] ?? "";
    if (candidate && candidate !== "0000" && candidate !== "(NONE)") {
      cipher = candidate;
      break;
    }
  }

  let key_exchange_group: string | null = null;
  const groupMatch = text.match(GROUP_RE);
  if (groupMatch?.[1]) {
    key_exchange_group = groupMatch[1].trim();
  }

  return { protocol, cipher, key_exchange_group };
}

export function probeTlsOpenSsl(
  host: string,
  port: number,
  timeoutMs: number,
  caFile: string | null,
  runner: CommandRunner = defaultCommandRunner,
): TlsProbeResult | null {
  const argv = [
    "openssl",
    "s_client",
    "-connect",
    `${host}:${port}`,
    "-groups",
    "X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1",
  ];
  if (net.isIP(host) === 0) {
    argv.push("-servername", host);
  }
  if (caFile) {
    argv.push("-CAfile", caFile);
  }
  const res = runner(argv, timeoutMs);
  if (!res) {
    return null;
  }
  const combined = `${res.stdout}\n${res.stderr}`;
  const parsed = parseOpenSslSClientOutput(combined);
  if (!parsed.protocol && !parsed.cipher) {
    return null;
  }
  return {
    host,
    port,
    connected: true,
    protocol: parsed.protocol,
    cipher: parsed.cipher,
    key_exchange_group: parsed.key_exchange_group,
    probe_method: "openssl",
  };
}

export function probeTlsNode(
  host: string,
  port: number,
  timeoutMs: number,
  caFile: string | null,
): Promise<TlsProbeResult> {
  return new Promise((resolve) => {
    const options: tls.ConnectionOptions = {
      host,
      port,
      timeout: timeoutMs,
      rejectUnauthorized: true,
    };
    if (net.isIP(host) === 0) {
      options.servername = host;
    }
    if (caFile) {
      options.ca = fs.readFileSync(caFile);
    }

    const socket = tls.connect(options, () => {
      const protocol = socket.getProtocol();
      const cipherInfo = socket.getCipher();
      const ephem = socket.getEphemeralKeyInfo() as {
        name?: string;
        type?: string;
        size?: number;
      } | null;
      const group = ephem?.name ?? null;
      socket.end();
      resolve({
        host,
        port,
        connected: true,
        protocol: protocol ?? null,
        cipher: cipherInfo?.standardName ?? cipherInfo?.name ?? null,
        key_exchange_group: group,
        probe_method: "node-tls",
      });
    });

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({
        host,
        port,
        connected: false,
        protocol: null,
        cipher: null,
        key_exchange_group: null,
        probe_method: "node-tls",
        error: `TLS connection timed out after ${timeoutMs}ms`,
      });
    });

    socket.on("error", (err) => {
      resolve({
        host,
        port,
        connected: false,
        protocol: null,
        cipher: null,
        key_exchange_group: null,
        probe_method: "node-tls",
        error: err.message,
      });
    });
  });
}

export function evaluateTlsProbe(
  result: TlsProbeResult,
  profile: Profile = "hybrid",
): { findings: Finding[]; assets: CryptoAsset[] } {
  const target = `${result.host}:${result.port}`;
  const policy = getPolicy(profile);
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  if (!result.connected) {
    findings.push(
      createFinding({
        id: "TLS-CONNECT-FAILED",
        title: `Failed to establish TLS connection to ${target}`,
        category: "tls",
        severity: "high",
        status: "fail",
        urgency: "hygiene",
        target,
        location: target,
        message: result.error ?? "TLS handshake failed.",
        remediation:
          "Verify host reachability, port, certificate chain, or supply --ca-file for private PKI.",
      }),
    );
    return { findings, assets };
  }

  // 1. Protocol version
  const proto = result.protocol ?? "unknown";
  if (proto === "TLSv1" || proto === "TLSv1.0" || proto === "TLSv1.1") {
    findings.push(
      createFinding({
        id: "TLS-PROTOCOL-LEGACY",
        title: `Endpoint negotiated deprecated protocol ${proto}`,
        category: "tls",
        severity: "critical",
        status: "fail",
        urgency: "hndl_immediate",
        target,
        location: target,
        algorithm: proto,
        message: `Negotiated deprecated ${proto}.`,
        remediation:
          "Disable TLS 1.0/1.1 and enable TLS 1.3 with X25519MLKEM768.",
      }),
    );
  } else if (proto === "TLSv1.2") {
    findings.push(
      createFinding({
        id: "TLS-PROTOCOL-TLS12",
        title: "Endpoint negotiated TLS 1.2 instead of TLS 1.3",
        category: "tls",
        severity: profile === "cnsa2" ? "high" : "medium",
        status: profile === "cnsa2" ? "fail" : "warn",
        urgency: "hndl_immediate",
        target,
        location: target,
        algorithm: proto,
        message:
          "Negotiated TLSv1.2. Hybrid post-quantum X25519MLKEM768 requires TLS 1.3.",
        remediation:
          "Enable TLS 1.3 on the server or load balancer and configure X25519MLKEM768.",
      }),
    );
  } else {
    findings.push(
      createFinding({
        id: "TLS-PROTOCOL-TLS13",
        title: "Endpoint supports TLS 1.3",
        category: "tls",
        severity: "info",
        status: "pass",
        urgency: "compliant",
        target,
        location: target,
        algorithm: proto,
        message: `Negotiated ${proto}.`,
        remediation: "None required.",
      }),
    );
  }

  // 2. Hybrid PQC key exchange group
  const group = result.key_exchange_group;
  if (group) {
    const upper = group.toUpperCase();
    const isAccepted = policy.accepted_tls_groups.some(
      (g) => g.toUpperCase() === upper,
    );
    const isPqc = upper.includes("MLKEM") || upper.includes("KYBER");
    assets.push({
      name: group,
      asset_type: "protocol",
      primitive: "tls-kex",
      location: target,
      quantum_safe: isPqc,
      hybrid:
        upper.includes("X25519") ||
        upper.includes("SECP") ||
        upper.includes("X448"),
      recommended_replacement: isAccepted
        ? null
        : (policy.preferred_tls_groups[0] ?? "X25519MLKEM768"),
    });
    if (isAccepted) {
      findings.push(
        createFinding({
          id: "TLS-KEX-PQC",
          title: `Endpoint negotiated hybrid post-quantum group ${group}`,
          category: "tls",
          severity: "info",
          status: "pass",
          urgency: "compliant",
          target,
          location: target,
          algorithm: group,
          message: `TLS key exchange protected by ${group} against harvest-now, decrypt-later.`,
          remediation: "None required.",
        }),
      );
    } else if (isPqc) {
      findings.push(
        createFinding({
          id: "TLS-KEX-PROFILE-MISMATCH",
          title: `Endpoint negotiated ${group}, below strict ${profile} group target`,
          category: "tls",
          severity: "medium",
          status: "warn",
          urgency: "transition_soon",
          target,
          location: target,
          algorithm: group,
          message: `Negotiated ${group}; ${profile} profile prefers ${policy.preferred_tls_groups[0]}.`,
          remediation: `Configure ${policy.preferred_tls_groups[0]} in the TLS group list.`,
        }),
      );
    } else {
      findings.push(
        createFinding({
          id: "TLS-KEX-CLASSICAL-ONLY",
          title: `Endpoint negotiated classical-only key exchange (${group})`,
          category: "tls",
          severity: "high",
          status: "fail",
          urgency: "hndl_immediate",
          target,
          location: target,
          algorithm: group,
          message: `Negotiated classical key exchange group ${group} without ML-KEM hybrid protection.`,
          remediation: `Enable ${policy.preferred_tls_groups[0]} on the TLS terminator (OpenSSL 3.5+, Nginx, Caddy, Envoy, or CDN).`,
        }),
      );
    }
  }

  // 3. Cipher suite check (AES-256-GCM target)
  const cipher = result.cipher;
  if (cipher) {
    const upperCipher = cipher.toUpperCase();
    const isAes256Gcm =
      upperCipher.includes("AES_256_GCM") || upperCipher.includes("AES256-GCM");
    assets.push({
      name: cipher,
      asset_type: "algorithm",
      primitive: "symmetric",
      location: target,
      quantum_safe: isAes256Gcm,
      hybrid: false,
      recommended_replacement: isAes256Gcm ? null : "TLS_AES_256_GCM_SHA384",
    });
    if (isAes256Gcm) {
      findings.push(
        createFinding({
          id: "TLS-CIPHER-AES256-GCM",
          title: `Endpoint negotiated 256-bit AEAD cipher ${cipher}`,
          category: "tls",
          severity: "info",
          status: "pass",
          urgency: "compliant",
          target,
          location: target,
          algorithm: cipher,
          message: `Negotiated ${cipher} meeting 256-bit post-quantum symmetric strength.`,
          remediation: "None required.",
        }),
      );
    } else {
      findings.push(
        createFinding({
          id: "TLS-CIPHER-BELOW-AES256",
          title: `Endpoint negotiated ${cipher} instead of AES-256-GCM`,
          category: "tls",
          severity: profile === "cnsa2" ? "high" : "low",
          status: profile === "cnsa2" ? "fail" : "warn",
          urgency: "hygiene",
          target,
          location: target,
          algorithm: cipher,
          message: `Negotiated ${cipher}; target symmetric cipher is TLS_AES_256_GCM_SHA384.`,
          remediation:
            "Prefer TLS_AES_256_GCM_SHA384 in the TLS 1.3 ciphersuite configuration.",
        }),
      );
    }
  }

  return { findings, assets };
}

export async function auditTlsEndpoints(
  hosts: readonly string[],
  options?: {
    profile?: Profile;
    timeoutMs?: number;
    caFile?: string | null;
    prober?: TlsProber;
    runner?: CommandRunner;
  },
): Promise<{ findings: Finding[]; assets: CryptoAsset[] }> {
  const profile = options?.profile ?? "hybrid";
  const timeoutMs = options?.timeoutMs ?? 8000;
  const caFile = options?.caFile ?? null;
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  for (const rawHost of hosts) {
    const { host, port } = parseHostTarget(rawHost);
    let probe: TlsProbeResult;
    if (options?.prober) {
      probe = await options.prober(host, port, timeoutMs, caFile);
    } else {
      const ossl = probeTlsOpenSsl(
        host,
        port,
        timeoutMs,
        caFile,
        options?.runner,
      );
      probe = ossl ?? (await probeTlsNode(host, port, timeoutMs, caFile));
    }
    const evaluated = evaluateTlsProbe(probe, profile);
    findings.push(...evaluated.findings);
    assets.push(...evaluated.assets);
  }

  return { findings, assets };
}
