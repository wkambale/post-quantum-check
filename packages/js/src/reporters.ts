import * as crypto from "node:crypto";

import type {
  AuditReport,
  CheckStatus,
  CryptoAsset,
  Finding,
  Severity,
} from "./models.js";
import { redactSensitiveText } from "./models.js";

export const REPORT_FORMATS = [
  "terminal",
  "text",
  "json",
  "markdown",
  "cyclonedx",
  "sarif",
] as const;

export type ReportFormat = (typeof REPORT_FORMATS)[number];

const ANSI_RESET = "\x1b[0m";
const ANSI_BOLD = "\x1b[1m";
const ANSI_DIM = "\x1b[2m";
const ANSI_GREEN = "\x1b[32m";
const ANSI_YELLOW = "\x1b[33m";
const ANSI_RED = "\x1b[31m";
const ANSI_CYAN = "\x1b[36m";

const STATUS_COLOR: Record<CheckStatus, string> = {
  pass: ANSI_GREEN,
  warn: ANSI_YELLOW,
  fail: ANSI_RED,
  skip: ANSI_DIM,
};

const SEVERITY_COLOR: Record<Severity, string> = {
  info: ANSI_CYAN,
  low: ANSI_DIM,
  medium: ANSI_YELLOW,
  high: ANSI_RED,
  critical: ANSI_BOLD + ANSI_RED,
};

function style(text: string, code: string, color: boolean): string {
  return color && code ? `${code}${text}${ANSI_RESET}` : text;
}

export function renderTerminal(report: AuditReport, color = true): string {
  const { summary } = report;
  const score = summary.readiness_score;
  const scoreColor =
    score >= 80 ? ANSI_GREEN : score >= 50 ? ANSI_YELLOW : ANSI_RED;

  const lines: string[] = [
    `${style(`post-quantum-check ${report.tool_version} (${report.profile} profile)`, ANSI_BOLD, color)} | readiness score: ${style(`${score}/100`, ANSI_BOLD + scoreColor, color)}`,
    `Summary: ${summary.by_status.pass} pass, ${summary.by_status.warn} warn, ${summary.by_status.fail} fail, ${summary.by_status.skip} skip | CBOM assets: ${summary.total_assets}`,
    `Severities: critical=${summary.by_severity.critical}, high=${summary.by_severity.high}, medium=${summary.by_severity.medium}, low=${summary.by_severity.low}, info=${summary.by_severity.info}`,
    "",
  ];

  const hndl = report.findings.filter(
    (f) =>
      (f.status === "fail" || f.status === "warn") &&
      f.urgency === "hndl_immediate",
  );
  if (hndl.length > 0) {
    lines.push(
      style(
        `Immediate Harvest-Now-Decrypt-Later (HNDL) priorities (${hndl.length}):`,
        ANSI_BOLD + ANSI_RED,
        color,
      ),
    );
    for (const f of hndl) {
      lines.push(`  - ${f.id} (${f.target}): ${f.title}`);
    }
    lines.push("");
  }

  if (report.findings.length === 0) {
    lines.push("No findings recorded.");
    return lines.join("\n");
  }

  for (const finding of report.findings) {
    const statusTag = style(
      `[${finding.status.toUpperCase().padEnd(4, " ")}]`,
      STATUS_COLOR[finding.status],
      color,
    );
    const sevTag = style(
      `[${finding.severity.toUpperCase().padEnd(8, " ")}]`,
      SEVERITY_COLOR[finding.severity],
      color,
    );
    const loc = finding.location ? ` @ ${finding.location}` : "";
    lines.push(
      `${statusTag}${sevTag} ${finding.id} ${finding.title} (${finding.target}${loc})`,
    );
    lines.push(`  ${finding.message}`);
    if (
      (finding.status === "warn" || finding.status === "fail") &&
      finding.remediation
    ) {
      lines.push(`  Fix: ${finding.remediation}`);
    }
  }

  return lines.join("\n");
}

export function renderJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

function escapeMdCell(value: string | null): string {
  if (!value) return "-";
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

export function renderMarkdown(report: AuditReport): string {
  const { summary } = report;
  const lines: string[] = [
    "# Post-Quantum Check report",
    "",
    `- **Tool version**: \`${report.tool_version}\``,
    `- **Policy profile**: \`${report.profile}\``,
    `- **Generated at**: \`${report.generated_at}\``,
    `- **Readiness score**: **${summary.readiness_score}/100**`,
    `- **Findings**: ${summary.by_status.pass} pass, ${summary.by_status.warn} warn, ${summary.by_status.fail} fail, ${summary.by_status.skip} skip`,
    `- **Severities**: critical=${summary.by_severity.critical}, high=${summary.by_severity.high}, medium=${summary.by_severity.medium}, low=${summary.by_severity.low}, info=${summary.by_severity.info}`,
    `- **CBOM assets discovered**: ${summary.total_assets}`,
    "",
    "## Findings",
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("No findings recorded.");
  } else {
    lines.push(
      "| Status | Severity | Urgency | ID | Target | Summary | Remediation |",
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- |");
    for (const f of report.findings) {
      const target =
        f.location && f.location !== f.target
          ? `${f.target} (\`${f.location}\`)`
          : f.target;
      const remediation =
        f.status === "warn" || f.status === "fail" ? f.remediation : "-";
      lines.push(
        `| ${f.status.toUpperCase()} | ${f.severity.toUpperCase()} | ${f.urgency} | \`${escapeMdCell(f.id)}\` | ${escapeMdCell(target)} | ${escapeMdCell(f.message)} | ${escapeMdCell(remediation)} |`,
      );
    }
  }

  if (report.assets.length > 0) {
    lines.push(
      "",
      "## Cryptographic Bill of Materials (CBOM)",
      "",
      "| Asset | Type | Primitive | Location | Quantum safe | Hybrid | Recommended replacement |",
      "| --- | --- | --- | --- | --- | --- | --- |",
    );
    for (const a of report.assets) {
      lines.push(
        `| \`${escapeMdCell(a.name)}\` | ${escapeMdCell(a.asset_type)} | ${escapeMdCell(a.primitive)} | \`${escapeMdCell(a.location)}\` | ${a.quantum_safe ? "yes" : "no"} | ${a.hybrid ? "yes" : "no"} | ${escapeMdCell(a.recommended_replacement)} |`,
      );
    }
  }

  return lines.join("\n");
}

function deterministicUuid(seed: string): string {
  const hash = crypto.createHash("sha256").update(seed).digest();
  hash[6] = ((hash[6] ?? 0) & 0x0f) | 0x50;
  hash[8] = ((hash[8] ?? 0) & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

const CDX_ASSET_TYPE_MAP: Record<string, string> = {
  algorithm: "algorithm",
  protocol: "protocol",
  "tls-endpoint": "protocol",
  "ssh-endpoint": "protocol",
  "ssh-key": "related-crypto-material",
  "ssh-config": "protocol",
  runtime: "related-crypto-material",
  library: "related-crypto-material",
};

function mapPrimitive(primitive: string): string {
  const lower = primitive.toLowerCase();
  if (lower.includes("kem") || lower.includes("kex")) return "kem";
  if (lower.includes("sig") || lower.includes("key")) return "signature";
  if (lower.includes("hash")) return "hash";
  if (lower.includes("sym") || lower.includes("aes")) return "ae";
  return "other";
}

function assetToCdxComponent(
  asset: CryptoAsset,
  idx: number,
): Record<string, unknown> {
  const cdxType = CDX_ASSET_TYPE_MAP[asset.asset_type] ?? "algorithm";
  const safeName = redactSensitiveText(asset.name);
  const safeLocation = redactSensitiveText(asset.location);

  const cryptoProperties: Record<string, unknown> = { assetType: cdxType };
  if (cdxType === "algorithm") {
    cryptoProperties.algorithmProperties = {
      primitive: mapPrimitive(asset.primitive),
    };
  } else if (cdxType === "protocol") {
    cryptoProperties.protocolProperties = {
      type:
        asset.asset_type.includes("tls") || asset.primitive.includes("tls")
          ? "tls"
          : "other",
    };
  } else {
    cryptoProperties.relatedCryptoMaterialProperties = {
      type: asset.asset_type === "ssh-key" ? "public-key" : "other",
    };
  }

  const properties: Array<{ name: string; value: string }> = [
    { name: "post-quantum-check:asset-type", value: asset.asset_type },
    { name: "post-quantum-check:primitive", value: asset.primitive },
    { name: "post-quantum-check:location", value: safeLocation },
    {
      name: "post-quantum-check:quantum-safe",
      value: asset.quantum_safe ? "true" : "false",
    },
    {
      name: "post-quantum-check:hybrid",
      value: asset.hybrid ? "true" : "false",
    },
  ];
  if (asset.recommended_replacement) {
    properties.push({
      name: "post-quantum-check:recommended-replacement",
      value: redactSensitiveText(asset.recommended_replacement),
    });
  }

  return {
    type: "cryptographic-asset",
    "bom-ref": `crypto-asset-${idx}-${deterministicUuid(`${safeName}:${safeLocation}:${idx}`)}`,
    name: safeName,
    cryptoProperties,
    properties,
  };
}

export function renderCycloneDx(report: AuditReport): string {
  const serial = `urn:uuid:${deterministicUuid(
    `${report.tool_version}|${report.profile}|${report.generated_at}|${report.assets.length}|${report.findings.length}`,
  )}`;
  const bom = {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: serial,
    version: 1,
    metadata: {
      timestamp: report.generated_at,
      tools: {
        components: [
          {
            type: "application",
            name: "post-quantum-check",
            version: report.tool_version,
          },
        ],
      },
      properties: [
        { name: "post-quantum-check:profile", value: report.profile },
        {
          name: "post-quantum-check:readiness-score",
          value: String(report.summary.readiness_score),
        },
      ],
    },
    components: report.assets.map((asset, i) =>
      assetToCdxComponent(asset, i + 1),
    ),
  };
  return JSON.stringify(bom, null, 2);
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function parseSarifLocation(finding: Finding): Record<string, unknown> {
  const raw = finding.location ?? finding.target;
  const match = raw.match(/^(.*):(\d+)$/);
  if (match?.[1] && match[2]) {
    return {
      physicalLocation: {
        artifactLocation: { uri: match[1].replace(/\\/g, "/") },
        region: { startLine: Math.max(1, Number.parseInt(match[2], 10)) },
      },
    };
  }
  return {
    physicalLocation: {
      artifactLocation: { uri: raw.replace(/\\/g, "/") },
    },
  };
}

export function renderSarif(report: AuditReport): string {
  const rulesById = new Map<string, Record<string, unknown>>();
  const results: Array<Record<string, unknown>> = [];

  for (const finding of report.findings) {
    if (finding.status === "pass" || finding.status === "skip") {
      continue;
    }
    if (!rulesById.has(finding.id)) {
      rulesById.set(finding.id, {
        id: finding.id,
        name: finding.id,
        shortDescription: { text: finding.title },
        fullDescription: { text: finding.message },
        help: { text: finding.remediation },
        defaultConfiguration: { level: sarifLevel(finding.severity) },
        properties: {
          category: finding.category,
          pqc_urgency: finding.urgency,
          tags: ["security", "cryptography", "post-quantum", finding.category],
        },
      });
    }
    const text = finding.remediation
      ? `${finding.message} Remediation: ${finding.remediation}`
      : finding.message;
    results.push({
      ruleId: finding.id,
      level: sarifLevel(finding.severity),
      message: { text },
      locations: [parseSarifLocation(finding)],
      properties: {
        pqc_severity: finding.severity,
        pqc_status: finding.status,
        pqc_urgency: finding.urgency,
        pqc_profile: report.profile,
        target: finding.target,
      },
    });
  }

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "post-quantum-check",
              version: report.tool_version,
              informationUri: "https://github.com/wkambale/post-quantum-check",
              rules: Array.from(rulesById.values()),
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

export function renderReport(
  report: AuditReport,
  format: string = "terminal",
  color = true,
): string {
  const norm = format.trim().toLowerCase();
  if (norm === "terminal" || norm === "text") {
    return renderTerminal(report, color && norm === "terminal");
  }
  if (norm === "json") return renderJson(report);
  if (norm === "markdown") return renderMarkdown(report);
  if (norm === "cyclonedx") return renderCycloneDx(report);
  if (norm === "sarif") return renderSarif(report);
  throw new Error(
    `Unsupported report format '${format}'. Expected one of: ${REPORT_FORMATS.join(", ")}`,
  );
}
