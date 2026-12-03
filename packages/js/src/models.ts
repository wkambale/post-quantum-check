export const VERSION = "0.1.1";

export type Profile = "hybrid" | "cnsa2";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type CheckStatus = "pass" | "warn" | "fail" | "skip";
export type Urgency =
  "hndl_immediate" | "transition_soon" | "hygiene" | "compliant";

export const PROFILES: readonly Profile[] = ["hybrid", "cnsa2"];
export const SEVERITIES: readonly Severity[] = [
  "info",
  "low",
  "medium",
  "high",
  "critical",
];

const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const SENSITIVE_KEY_NAMES = new Set([
  "privatekey",
  "secret",
  "secretkey",
  "passphrase",
  "password",
  "token",
  "apikey",
]);

export function severityMeetsThreshold(
  severity: Severity,
  threshold: Severity,
): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold];
}

export function redactSensitiveText(text: string): string {
  return text.replace(PRIVATE_KEY_BLOCK_RE, "<redacted-private-key>");
}

export function redactMetadata(
  data: Record<string, unknown>,
  depth = 0,
): Record<string, unknown> {
  if (depth > 5) {
    return {};
  }
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(data)) {
    const norm = key.replace(/[_-]+/g, "").toLowerCase();
    if (SENSITIVE_KEY_NAMES.has(norm)) {
      out[key] = "<redacted>";
    } else if (typeof value === "string") {
      out[key] = redactSensitiveText(value);
    } else if (Array.isArray(value)) {
      out[key] = value
        .slice(0, 50)
        .map((item) =>
          typeof item === "string" ? redactSensitiveText(item) : item,
        );
    } else if (value !== null && typeof value === "object") {
      out[key] = redactMetadata(value as Record<string, unknown>, depth + 1);
    } else {
      out[key] = value;
    }
  }
  return out;
}

export interface Finding {
  readonly id: string;
  readonly title: string;
  readonly category: string;
  readonly severity: Severity;
  readonly status: CheckStatus;
  readonly urgency: Urgency;
  readonly target: string;
  readonly location: string | null;
  readonly algorithm: string | null;
  readonly message: string;
  readonly remediation: string;
  readonly reference: string | null;
  readonly metadata: Record<string, unknown>;
}

export interface FindingInput {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  status: CheckStatus;
  urgency: Urgency;
  target: string;
  message: string;
  remediation: string;
  location?: string | null;
  algorithm?: string | null;
  reference?: string | null;
  metadata?: Record<string, unknown>;
}

export function createFinding(input: FindingInput): Finding {
  return {
    id: input.id,
    title: input.title,
    category: input.category,
    severity: input.severity,
    status: input.status,
    urgency: input.urgency,
    target: input.target,
    location: input.location ?? null,
    algorithm: input.algorithm ?? null,
    message: redactSensitiveText(input.message),
    remediation: redactSensitiveText(input.remediation),
    reference: input.reference ?? null,
    metadata: redactMetadata(input.metadata ?? {}),
  };
}

export interface CryptoAsset {
  readonly name: string;
  readonly asset_type: string;
  readonly primitive: string;
  readonly location: string;
  readonly quantum_safe: boolean;
  readonly hybrid: boolean;
  readonly recommended_replacement: string | null;
}

export interface AuditSummary {
  readiness_score: number;
  total_findings: number;
  total_assets: number;
  by_severity: Record<Severity, number>;
  by_status: Record<CheckStatus, number>;
}

export interface AuditReport {
  tool: "post-quantum-check";
  tool_version: string;
  profile: Profile;
  generated_at: string;
  summary: AuditSummary;
  findings: Finding[];
  assets: CryptoAsset[];
}

export function computeReadinessScore(findings: readonly Finding[]): number {
  if (findings.length === 0) {
    return 100;
  }
  let penalty = 0;
  const seenKeys = new Set<string>();
  for (const item of findings) {
    if (item.status === "pass" || item.status === "skip") {
      continue;
    }
    const key =
      item.category === "codebase" || item.category === "dependency"
        ? `${item.category}|${item.id}|${item.severity}`
        : `${item.category}|${item.id}|${item.target}|${item.severity}`;
    if (seenKeys.has(key)) {
      continue;
    }
    seenKeys.add(key);
    if (item.severity === "critical") {
      penalty += 25;
    } else if (item.severity === "high") {
      penalty += 15;
    } else if (item.severity === "medium") {
      penalty += 8;
    } else if (item.severity === "low") {
      penalty += 3;
    }
  }
  return Math.max(0, 100 - penalty);
}

export function buildAuditReport(
  profile: Profile,
  findings: Finding[],
  assets: CryptoAsset[],
  options?: { toolVersion?: string; generatedAt?: string },
): AuditReport {
  const by_severity: Record<Severity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  const by_status: Record<CheckStatus, number> = {
    pass: 0,
    warn: 0,
    fail: 0,
    skip: 0,
  };
  for (const f of findings) {
    by_severity[f.severity] += 1;
    by_status[f.status] += 1;
  }
  const sanitizedAssets: CryptoAsset[] = assets.map((a) => ({
    ...a,
    name: redactSensitiveText(a.name),
    location: redactSensitiveText(a.location),
    recommended_replacement:
      a.recommended_replacement !== null
        ? redactSensitiveText(a.recommended_replacement)
        : null,
  }));
  const generatedAt =
    options?.generatedAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  return {
    tool: "post-quantum-check",
    tool_version: options?.toolVersion ?? VERSION,
    profile,
    generated_at: generatedAt,
    summary: {
      readiness_score: computeReadinessScore(findings),
      total_findings: findings.length,
      total_assets: sanitizedAssets.length,
      by_severity,
      by_status,
    },
    findings,
    assets: sanitizedAssets,
  };
}

export function hasFailures(report: AuditReport, failOn: Severity): boolean {
  return report.findings.some(
    (item) =>
      (item.status === "fail" || item.status === "warn") &&
      severityMeetsThreshold(item.severity, failOn),
  );
}

export function evaluateExitCode(
  report: AuditReport,
  failOn: Severity | null,
): number {
  if (failOn !== null && hasFailures(report, failOn)) {
    return 1;
  }
  return 0;
}
