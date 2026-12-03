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

const STATUS_ORDER: Record<CheckStatus, number> = {
  fail: 0,
  warn: 1,
  skip: 2,
  pass: 3,
};

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const CATEGORY_ORDER: readonly (readonly [string, string])[] = [
  ["system", "System and runtimes"],
  ["tls", "Live TLS endpoints"],
  ["ssh", "SSH keys and configuration"],
  ["dependency", "Dependencies and containers"],
  ["codebase", "Codebase findings"],
];

const GROUPED_CATEGORIES = new Set(["dependency", "codebase"]);
const MAX_SAMPLE_LOCATIONS = 5;
const MAX_PRIORITY_ACTIONS = 5;

function style(text: string, code: string, color: boolean): string {
  return color && code ? `${code}${text}${ANSI_RESET}` : text;
}

function sectionCounts(findings: readonly Finding[]): string {
  const counts: Record<CheckStatus, number> = {
    fail: 0,
    warn: 0,
    pass: 0,
    skip: 0,
  };
  for (const item of findings) {
    counts[item.status] += 1;
  }
  const order: readonly CheckStatus[] = ["fail", "warn", "pass", "skip"];
  return order
    .filter((st) => counts[st] > 0)
    .map((st) => `${counts[st]} ${st}`)
    .join(", ");
}

function formatSingleFinding(
  finding: Finding,
  color: boolean,
  showLocation = true,
): string[] {
  const statusTag = style(
    `[${finding.status.toUpperCase().padEnd(4, " ")}]`,
    STATUS_COLOR[finding.status],
    color,
  );
  const sevTag =
    finding.status === "fail" || finding.status === "warn"
      ? style(
          `[${finding.severity.toUpperCase().padEnd(8, " ")}]`,
          SEVERITY_COLOR[finding.severity],
          color,
        )
      : " ".repeat(10);
  const hndlTag =
    (finding.status === "fail" || finding.status === "warn") &&
    finding.urgency === "hndl_immediate"
      ? ` ${style("[HNDL]", ANSI_BOLD + ANSI_RED, color)}`
      : "";
  const loc =
    showLocation && finding.location && finding.location !== finding.target
      ? ` @ ${finding.location}`
      : "";
  const targetPart = finding.target ? ` (${finding.target}${loc})` : "";
  const lines = [
    `  ${statusTag} ${sevTag} ${finding.id}  ${finding.title}${targetPart}${hndlTag}`,
    `         ${finding.message}`,
  ];
  if (
    (finding.status === "warn" || finding.status === "fail") &&
    finding.remediation &&
    finding.remediation !== "None required."
  ) {
    lines.push(`         Fix: ${finding.remediation}`);
  } else if (
    finding.status === "skip" &&
    finding.remediation &&
    finding.remediation !== "None required."
  ) {
    lines.push(`         Action: ${finding.remediation}`);
  }
  return lines;
}

function formatGroupedFindings(
  findings: readonly Finding[],
  color: boolean,
): string[] {
  const groups = new Map<string, Finding[]>();
  for (const item of findings) {
    const key = `${item.status}|${item.severity}|${item.id}`;
    const list = groups.get(key) ?? [];
    list.push(item);
    groups.set(key, list);
  }

  const ordered = Array.from(groups.values()).sort((a, b) => {
    const fa = a[0]!;
    const fb = b[0]!;
    const stDiff = STATUS_ORDER[fa.status] - STATUS_ORDER[fb.status];
    if (stDiff !== 0) return stDiff;
    const sevDiff = SEVERITY_RANK[fb.severity] - SEVERITY_RANK[fa.severity];
    if (sevDiff !== 0) return sevDiff;
    return fa.id.localeCompare(fb.id);
  });

  const lines: string[] = [];
  for (const items of ordered) {
    const first = items[0]!;
    const count = items.length;
    const statusTag = style(
      `[${first.status.toUpperCase().padEnd(4, " ")}]`,
      STATUS_COLOR[first.status],
      color,
    );

    if (first.status === "pass") {
      const noun = count === 1 ? "location" : "locations";
      lines.push(
        `  ${statusTag} ${" ".repeat(10)} ${first.id}  ${first.title} (${count} ${noun})`,
      );
      continue;
    }

    if (first.status === "skip") {
      for (const skipItem of items) {
        lines.push(...formatSingleFinding(skipItem, color, false));
      }
      continue;
    }

    const sevTag = style(
      `[${first.severity.toUpperCase().padEnd(8, " ")}]`,
      SEVERITY_COLOR[first.severity],
      color,
    );
    const hndlTag =
      first.urgency === "hndl_immediate"
        ? ` ${style("[HNDL]", ANSI_BOLD + ANSI_RED, color)}`
        : "";
    const noun = count === 1 ? "occurrence" : "occurrences";
    lines.push(
      `  ${statusTag} ${sevTag} ${first.id}  ${first.title} (${count} ${noun})${hndlTag}`,
    );

    const locations: string[] = [];
    const seenLocs = new Set<string>();
    for (const item of items) {
      const loc = item.location ?? item.target;
      if (loc && !seenLocs.has(loc)) {
        seenLocs.add(loc);
        locations.push(loc);
      }
    }
    if (locations.length > 0) {
      const sample = locations.slice(0, MAX_SAMPLE_LOCATIONS);
      const extra = locations.length - sample.length;
      const label = locations.length === 1 ? "Location" : "Locations";
      const suffix = extra > 0 ? ` (+${extra} more)` : "";
      lines.push(`         ${label}: ${sample.join(", ")}${suffix}`);
    }

    if (first.remediation && first.remediation !== "None required.") {
      lines.push(`         Fix: ${first.remediation}`);
    }
  }
  return lines;
}

function formatPriorityActions(
  findings: readonly Finding[],
  color: boolean,
): string[] {
  const groups = new Map<string, Finding[]>();
  for (const item of findings) {
    if (item.status === "fail" || item.status === "warn") {
      const key = `${item.id}|${item.category}`;
      const list = groups.get(key) ?? [];
      list.push(item);
      groups.set(key, list);
    }
  }
  if (groups.size === 0) return [];

  const ranked = Array.from(groups.values()).sort((a, b) => {
    const fa = a[0]!;
    const fb = b[0]!;
    const hndlDiff =
      (fa.urgency === "hndl_immediate" ? 0 : 1) -
      (fb.urgency === "hndl_immediate" ? 0 : 1);
    if (hndlDiff !== 0) return hndlDiff;
    const sevDiff = SEVERITY_RANK[fb.severity] - SEVERITY_RANK[fa.severity];
    if (sevDiff !== 0) return sevDiff;
    const stDiff = STATUS_ORDER[fa.status] - STATUS_ORDER[fb.status];
    if (stDiff !== 0) return stDiff;
    return fa.id.localeCompare(fb.id);
  });

  const lines: string[] = [
    style("Priority next steps (HNDL first):", ANSI_BOLD, color),
  ];
  const shown = ranked.slice(0, MAX_PRIORITY_ACTIONS);
  for (let i = 0; i < shown.length; i += 1) {
    const items = shown[i]!;
    const first = items[0]!;
    const sevTag = style(
      `[${first.severity.toUpperCase().padEnd(8, " ")}]`,
      SEVERITY_COLOR[first.severity],
      color,
    );
    const hndl =
      first.urgency === "hndl_immediate"
        ? ` ${style("[HNDL]", ANSI_BOLD + ANSI_RED, color)}`
        : "";
    const scope =
      items.length === 1
        ? first.target
        : `${items.length} ${GROUPED_CATEGORIES.has(first.category) ? "locations" : "targets"}`;
    const action = first.remediation || first.title;
    lines.push(
      `  ${i + 1}. ${sevTag} ${first.id} (${scope})${hndl}: ${action}`,
    );
  }
  const remaining = ranked.length - shown.length;
  if (remaining > 0) {
    lines.push(
      `  ... and ${remaining} more rule(s); pass --verbose to inspect all.`,
    );
  }
  return lines;
}

export function renderTerminal(
  report: AuditReport,
  color = true,
  verbose = false,
): string {
  const { summary } = report;
  const score = summary.readiness_score;
  const scoreColor =
    score >= 80 ? ANSI_GREEN : score >= 50 ? ANSI_YELLOW : ANSI_RED;

  const lines: string[] = [
    `${style(`Post-Quantum Check ${report.tool_version} (${report.profile} profile)`, ANSI_BOLD, color)} | readiness score: ${style(`${score}/100`, ANSI_BOLD + scoreColor, color)}`,
    "-".repeat(72),
    `Summary: ${summary.by_status.pass} pass, ${summary.by_status.warn} warn, ${summary.by_status.fail} fail, ${summary.by_status.skip} skip | CBOM assets: ${summary.total_assets}`,
    `Severities: critical=${summary.by_severity.critical}, high=${summary.by_severity.high}, medium=${summary.by_severity.medium}, low=${summary.by_severity.low}, info=${summary.by_severity.info}`,
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("No findings recorded.");
    return lines.join("\n");
  }

  const byCategory = new Map<string, Finding[]>();
  for (const finding of report.findings) {
    const list = byCategory.get(finding.category) ?? [];
    list.push(finding);
    byCategory.set(finding.category, list);
  }

  const orderedSections: Array<readonly [string, string]> = [...CATEGORY_ORDER];
  const known = new Set(CATEGORY_ORDER.map(([cat]) => cat));
  for (const extraCat of Array.from(byCategory.keys()).sort()) {
    if (!known.has(extraCat)) {
      const title = extraCat
        .replace(/_/g, " ")
        .replace(/\b\w/g, (c) => c.toUpperCase());
      orderedSections.push([extraCat, title]);
    }
  }

  let sectionNum = 0;
  for (const [catKey, catTitle] of orderedSections) {
    const catFindings = byCategory.get(catKey);
    if (!catFindings || catFindings.length === 0) continue;
    sectionNum += 1;
    lines.push(
      style(
        `${sectionNum}. ${catTitle} (${sectionCounts(catFindings)})`,
        ANSI_BOLD + ANSI_CYAN,
        color,
      ),
    );
    if (!verbose && GROUPED_CATEGORIES.has(catKey)) {
      lines.push(...formatGroupedFindings(catFindings, color));
    } else {
      const sorted = [...catFindings].sort((a, b) => {
        const stDiff = STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
        if (stDiff !== 0) return stDiff;
        const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
        if (sevDiff !== 0) return sevDiff;
        const tgtDiff = a.target.localeCompare(b.target);
        if (tgtDiff !== 0) return tgtDiff;
        return a.id.localeCompare(b.id);
      });
      for (const item of sorted) {
        lines.push(...formatSingleFinding(item, color));
      }
    }
    lines.push("");
  }

  const priority = formatPriorityActions(report.findings, color);
  if (priority.length > 0) {
    lines.push(...priority, "");
  }

  if (!verbose) {
    lines.push(
      style(
        "Tip: Re-run with --verbose for per-file details, or --format markdown|cyclonedx|sarif --output <file>.",
        ANSI_DIM,
        color,
      ),
    );
  }

  return lines.join("\n").trimEnd();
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
  verbose = false,
): string {
  const norm = format.trim().toLowerCase();
  if (norm === "terminal" || norm === "text") {
    return renderTerminal(report, color && norm === "terminal", verbose);
  }
  if (norm === "json") return renderJson(report);
  if (norm === "markdown") return renderMarkdown(report);
  if (norm === "cyclonedx") return renderCycloneDx(report);
  if (norm === "sarif") return renderSarif(report);
  throw new Error(
    `Unsupported report format '${format}'. Expected one of: ${REPORT_FORMATS.join(", ")}`,
  );
}
