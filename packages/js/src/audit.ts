import * as fs from "node:fs";
import * as path from "node:path";

import {
  DEFAULT_MAX_SCAN_FILES,
  isBroadSystemPath,
  scanCodebase,
} from "./auditors/codebase.js";
import type { SshHostProber } from "./auditors/ssh.js";
import { auditSsh } from "./auditors/ssh.js";
import type { CommandRunner } from "./auditors/system.js";
import { auditSystem } from "./auditors/system.js";
import type { TlsProber } from "./auditors/tls.js";
import { auditTlsEndpoints } from "./auditors/tls.js";
import type { AuditReport, CryptoAsset, Finding, Profile } from "./models.js";
import { buildAuditReport, createFinding } from "./models.js";

export interface RunAuditOptions {
  path?: string | null;
  hosts?: readonly string[];
  profile?: Profile;
  includeSystem?: boolean;
  includeSsh?: boolean;
  includeScan?: boolean;
  allowBroadScan?: boolean;
  maxFiles?: number;
  sshDir?: string;
  sshHost?: string | null;
  sshPort?: number;
  tlsTimeoutMs?: number;
  caFile?: string | null;
  runner?: CommandRunner;
  tlsProber?: TlsProber;
  sshProber?: SshHostProber;
  onStep?: (message: string) => void;
}

export async function runAudit(
  options: RunAuditOptions = {},
): Promise<AuditReport> {
  const profile = options.profile ?? "hybrid";
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  const includeSystem = options.includeSystem ?? true;
  const includeSsh = options.includeSsh ?? true;
  const hasHosts = Boolean(options.hosts && options.hosts.length > 0);
  const runScan = Boolean((options.includeScan ?? true) && options.path);
  const totalSteps =
    Number(includeSystem) +
    Number(includeSsh) +
    Number(hasHosts) +
    Number(runScan);
  let step = 0;

  const emitStep = (label: string): void => {
    step += 1;
    options.onStep?.(`[${step}/${Math.max(1, totalSteps)}] ${label}`);
  };

  if (includeSystem) {
    emitStep("Auditing local system and runtimes...");
    const sys = auditSystem(profile, { runner: options.runner });
    findings.push(...sys.findings);
    assets.push(...sys.assets);
  }

  if (includeSsh) {
    const sshLabel = options.sshHost
      ? `Auditing SSH keys and remote host (${options.sshHost}:${options.sshPort ?? 22})...`
      : "Auditing local SSH keys and configuration...";
    emitStep(sshLabel);
    const ssh = await auditSsh({
      profile,
      sshDir: options.sshDir,
      host: options.sshHost,
      port: options.sshPort,
      hostProber: options.sshProber,
    });
    findings.push(...ssh.findings);
    assets.push(...ssh.assets);
  }

  if (hasHosts && options.hosts) {
    const preview =
      options.hosts.slice(0, 3).join(", ") +
      (options.hosts.length > 3 ? ` (+${options.hosts.length - 3} more)` : "");
    emitStep(`Probing live TLS endpoints (${preview})...`);
    const tls = await auditTlsEndpoints(options.hosts, {
      profile,
      timeoutMs: options.tlsTimeoutMs,
      caFile: options.caFile,
      prober: options.tlsProber,
      runner: options.runner,
    });
    findings.push(...tls.findings);
    assets.push(...tls.assets);
  }

  if (runScan && options.path) {
    const resolved = path.resolve(options.path);
    const allowBroadScan = options.allowBroadScan ?? false;
    const isDir =
      fs.existsSync(resolved) && fs.statSync(resolved).isDirectory();
    if (isDir && !allowBroadScan && isBroadSystemPath(resolved)) {
      emitStep(
        `Skipping codebase scan (broad directory '${resolved}'; pass a project path or --allow-broad-scan)`,
      );
      findings.push(
        createFinding({
          id: "SCAN-SKIPPED-BROAD-PATH",
          title: "Skipped recursive codebase scan of home or system directory",
          category: "codebase",
          severity: "info",
          status: "skip",
          urgency: "hygiene",
          target: resolved,
          message: `Skipped recursive scan of broad directory '${resolved}' so the audit stays fast and targeted. System, SSH, and TLS checks still ran.`,
          remediation:
            "Run inside a project directory, pass a specific path (e.g. `post-quantum-check audit ./my-project`), or pass --allow-broad-scan.",
        }),
      );
    } else {
      emitStep(`Scanning codebase (${resolved})...`);
      const scan = scanCodebase(resolved, profile, {
        allowBroadScan,
        maxFiles: options.maxFiles ?? DEFAULT_MAX_SCAN_FILES,
      });
      findings.push(...scan.findings);
      assets.push(...scan.assets);
    }
  }

  return buildAuditReport(profile, findings, assets);
}
