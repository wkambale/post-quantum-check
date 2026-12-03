import { scanCodebase } from "./auditors/codebase.js";
import type { SshHostProber } from "./auditors/ssh.js";
import { auditSsh } from "./auditors/ssh.js";
import type { CommandRunner } from "./auditors/system.js";
import { auditSystem } from "./auditors/system.js";
import type { TlsProber } from "./auditors/tls.js";
import { auditTlsEndpoints } from "./auditors/tls.js";
import type { AuditReport, CryptoAsset, Finding, Profile } from "./models.js";
import { buildAuditReport } from "./models.js";

export interface RunAuditOptions {
  path?: string | null;
  hosts?: readonly string[];
  profile?: Profile;
  includeSystem?: boolean;
  includeSsh?: boolean;
  includeScan?: boolean;
  sshDir?: string;
  sshHost?: string | null;
  sshPort?: number;
  tlsTimeoutMs?: number;
  caFile?: string | null;
  runner?: CommandRunner;
  tlsProber?: TlsProber;
  sshProber?: SshHostProber;
}

export async function runAudit(
  options: RunAuditOptions = {},
): Promise<AuditReport> {
  const profile = options.profile ?? "hybrid";
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  if (options.includeSystem ?? true) {
    const sys = auditSystem(profile, { runner: options.runner });
    findings.push(...sys.findings);
    assets.push(...sys.assets);
  }

  if (options.includeSsh ?? true) {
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

  if (options.hosts && options.hosts.length > 0) {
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

  if ((options.includeScan ?? true) && options.path) {
    const scan = scanCodebase(options.path, profile);
    findings.push(...scan.findings);
    assets.push(...scan.assets);
  }

  return buildAuditReport(profile, findings, assets);
}
