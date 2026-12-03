import type { CheckStatus, Profile, Severity, Urgency } from "./models.js";

export type SemverTuple = readonly [number, number, number];

export interface PolicySpec {
  readonly profile: Profile;
  readonly description: string;
  readonly min_tls_version: string;
  readonly preferred_tls_groups: readonly string[];
  readonly accepted_tls_groups: readonly string[];
  readonly preferred_kem: string;
  readonly accepted_kems: readonly string[];
  readonly preferred_dsa: string;
  readonly accepted_dsas: readonly string[];
  readonly preferred_symmetric: readonly string[];
  readonly preferred_hashes: readonly string[];
  readonly preferred_ssh_kex: readonly string[];
  readonly min_openssl: SemverTuple;
  readonly min_openssh: SemverTuple;
  readonly min_node_pqc: SemverTuple;
  readonly min_go_pqc: SemverTuple;
  readonly min_python_cryptography: SemverTuple;
}

export const HYBRID_POLICY: PolicySpec = {
  profile: "hybrid",
  description:
    "Default practical transition baseline: hybrid X25519+ML-KEM (X25519MLKEM768) for TLS and mlkem768x25519-sha256 for SSH, ML-DSA-65/87 signatures, and AES-256-GCM symmetric encryption.",
  min_tls_version: "TLSv1.3",
  preferred_tls_groups: ["X25519MLKEM768", "SecP384r1MLKEM1024"],
  accepted_tls_groups: [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
  ],
  preferred_kem: "ML-KEM-768",
  accepted_kems: ["X25519MLKEM768", "ML-KEM-768", "ML-KEM-1024"],
  preferred_dsa: "ML-DSA-65",
  accepted_dsas: ["ML-DSA-65", "ML-DSA-87"],
  preferred_symmetric: ["AES-256-GCM", "TLS_AES_256_GCM_SHA384"],
  preferred_hashes: ["SHA-256", "SHA-384", "SHA-512"],
  preferred_ssh_kex: [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
  ],
  min_openssl: [3, 5, 0],
  min_openssh: [10, 0, 0],
  min_node_pqc: [24, 7, 0],
  min_go_pqc: [1, 24, 0],
  min_python_cryptography: [50, 0, 0],
};

export const CNSA2_POLICY: PolicySpec = {
  profile: "cnsa2",
  description:
    "Strict NSA CNSA 2.0 target profile: ML-KEM-1024, ML-DSA-87, AES-256-GCM, and SHA-384/SHA-512 (hybrid SecP384r1MLKEM1024 allowed during transition).",
  min_tls_version: "TLSv1.3",
  preferred_tls_groups: ["SecP384r1MLKEM1024", "MLKEM1024"],
  accepted_tls_groups: ["SecP384r1MLKEM1024", "MLKEM1024"],
  preferred_kem: "ML-KEM-1024",
  accepted_kems: ["ML-KEM-1024", "SecP384r1MLKEM1024"],
  preferred_dsa: "ML-DSA-87",
  accepted_dsas: ["ML-DSA-87"],
  preferred_symmetric: ["AES-256-GCM", "TLS_AES_256_GCM_SHA384"],
  preferred_hashes: ["SHA-384", "SHA-512"],
  preferred_ssh_kex: ["mlkem768x25519-sha256"],
  min_openssl: [3, 5, 0],
  min_openssh: [10, 0, 0],
  min_node_pqc: [24, 7, 0],
  min_go_pqc: [1, 24, 0],
  min_python_cryptography: [50, 0, 0],
};

export const CNSA2_MILESTONES: readonly (readonly [string, string])[] = [
  [
    "2026-12",
    "NSA, CISA, ONCD advisory and joint tech statement emphasize prioritizing hybrid X25519+ML-KEM, ML-DSA, and AES-256-GCM.",
  ],
  [
    "2027-01",
    "CNSA 2.0 target: new acquisitions for web/cloud/networking/software should support and prefer CNSA 2.0 algorithms.",
  ],
  [
    "2030-01",
    "CNSA 2.0 target: software/firmware signing and web/cloud services transition to exclusively CNSA 2.0 algorithms.",
  ],
  [
    "2031-01",
    "CNSA 2.0 target: traditional networking equipment transitions to exclusively CNSA 2.0 algorithms.",
  ],
  [
    "2033-01",
    "CNSA 2.0 target: all remaining NSS systems exclusively use CNSA 2.0 post-quantum algorithms.",
  ],
];

export function getPolicy(profile: Profile): PolicySpec {
  return profile === "cnsa2" ? CNSA2_POLICY : HYBRID_POLICY;
}

export function parseSemver(raw: string): SemverTuple {
  const match = raw.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) {
    return [0, 0, 0];
  }
  return [
    Number.parseInt(match[1] ?? "0", 10),
    Number.parseInt(match[2] ?? "0", 10),
    Number.parseInt(match[3] ?? "0", 10),
  ];
}

export function versionAtLeast(
  actual: SemverTuple,
  minimum: SemverTuple,
): boolean {
  if (actual[0] !== minimum[0]) return actual[0] > minimum[0];
  if (actual[1] !== minimum[1]) return actual[1] > minimum[1];
  return actual[2] >= minimum[2];
}

export interface AlgorithmAssessment {
  algorithm: string;
  status: CheckStatus;
  severity: Severity;
  urgency: Urgency;
  quantum_safe: boolean;
  hybrid: boolean;
  message: string;
  remediation: string;
  recommended_replacement: string | null;
}

export function assessAlgorithm(
  name: string,
  profile: Profile = "hybrid",
): AlgorithmAssessment {
  const norm = name.trim().toUpperCase().replace(/_/g, "-");
  const policy = getPolicy(profile);

  if (
    [
      "MD5",
      "SHA1",
      "SHA-1",
      "DES",
      "3DES",
      "TRIPLE-DES",
      "RC4",
      "AES-128-ECB",
      "AES-256-ECB",
    ].includes(norm)
  ) {
    return {
      algorithm: name,
      status: "fail",
      severity: "critical",
      urgency: "hndl_immediate",
      quantum_safe: false,
      hybrid: false,
      message: `${name} is cryptographically broken and must be retired immediately.`,
      remediation:
        "Migrate symmetric encryption to AES-256-GCM and hashes to SHA-384/SHA-512.",
      recommended_replacement: "AES-256-GCM / SHA-384",
    };
  }

  if (
    [
      "AES-256-GCM",
      "TLS-AES-256-GCM-SHA384",
      "AES256-GCM@OPENSSH.COM",
    ].includes(norm)
  ) {
    return {
      algorithm: name,
      status: "pass",
      severity: "info",
      urgency: "compliant",
      quantum_safe: true,
      hybrid: false,
      message: `${name} meets 256-bit post-quantum symmetric security requirements.`,
      remediation: "None required.",
      recommended_replacement: null,
    };
  }

  if (
    norm.startsWith("AES-128") ||
    norm.includes("CBC") ||
    norm === "TLS-AES-128-GCM-SHA256"
  ) {
    return {
      algorithm: name,
      status: "warn",
      severity: "medium",
      urgency: "hygiene",
      quantum_safe: false,
      hybrid: false,
      message: `${name} does not meet the 256-bit AEAD target (AES-256-GCM).`,
      remediation: "Upgrade symmetric encryption to AES-256-GCM.",
      recommended_replacement: "AES-256-GCM",
    };
  }

  if (
    norm === "X25519MLKEM768" ||
    norm === "MLKEM768X25519-SHA256" ||
    norm === "SECP256R1MLKEM768"
  ) {
    if (profile === "cnsa2") {
      return {
        algorithm: name,
        status: "warn",
        severity: "medium",
        urgency: "transition_soon",
        quantum_safe: true,
        hybrid: true,
        message: `${name} is hybrid PQC (ML-KEM-768), but CNSA 2.0 targets ML-KEM-1024.`,
        remediation:
          "Prefer SecP384r1MLKEM1024 or ML-KEM-1024 for strict CNSA 2.0 compliance.",
        recommended_replacement: "SecP384r1MLKEM1024",
      };
    }
    return {
      algorithm: name,
      status: "pass",
      severity: "info",
      urgency: "compliant",
      quantum_safe: true,
      hybrid: true,
      message: `${name} provides hybrid post-quantum key exchange protection against HNDL.`,
      remediation: "None required.",
      recommended_replacement: null,
    };
  }

  if (
    [
      "SECP384R1MLKEM1024",
      "ML-KEM-1024",
      "MLKEM1024",
      "ML-DSA-87",
      "MLDSA87",
    ].includes(norm)
  ) {
    return {
      algorithm: name,
      status: "pass",
      severity: "info",
      urgency: "compliant",
      quantum_safe: true,
      hybrid: norm.includes("SECP384"),
      message: `${name} satisfies both hybrid and strict NSA CNSA 2.0 PQC requirements.`,
      remediation: "None required.",
      recommended_replacement: null,
    };
  }

  if (["ML-KEM-768", "MLKEM768", "ML-DSA-65", "MLDSA65"].includes(norm)) {
    const isCnsa = profile === "cnsa2";
    const rec = norm.includes("KEM") ? "ML-KEM-1024" : "ML-DSA-87";
    return {
      algorithm: name,
      status: isCnsa ? "warn" : "pass",
      severity: isCnsa ? "medium" : "info",
      urgency: isCnsa ? "transition_soon" : "compliant",
      quantum_safe: true,
      hybrid: false,
      message: isCnsa
        ? `${name} is NIST PQC, but CNSA 2.0 requires ${rec}.`
        : `${name} meets NIST PQC hybrid profile requirements.`,
      remediation: isCnsa
        ? `Upgrade to ${rec} for CNSA 2.0.`
        : "None required.",
      recommended_replacement: isCnsa ? rec : null,
    };
  }

  if (
    norm.startsWith("RSA") ||
    norm === "X25519" ||
    norm === "ECDH" ||
    norm === "P-256" ||
    norm === "P-384" ||
    norm === "SECP256R1"
  ) {
    return {
      algorithm: name,
      status: "fail",
      severity: "high",
      urgency: "hndl_immediate",
      quantum_safe: false,
      hybrid: false,
      message: `${name} is classical-only asymmetric cryptography vulnerable to Shor's algorithm.`,
      remediation: `Migrate key agreement to hybrid ${policy.preferred_tls_groups[0]} or ${policy.preferred_kem}, and signatures to ${policy.preferred_dsa}.`,
      recommended_replacement:
        policy.preferred_tls_groups[0] ?? "X25519MLKEM768",
    };
  }

  return {
    algorithm: name,
    status: "warn",
    severity: "low",
    urgency: "transition_soon",
    quantum_safe: false,
    hybrid: false,
    message: `${name} is not in the recognized post-quantum baseline.`,
    remediation: `Evaluate migration toward ${policy.preferred_kem}, ${policy.preferred_dsa}, and AES-256-GCM.`,
    recommended_replacement: policy.preferred_kem,
  };
}
