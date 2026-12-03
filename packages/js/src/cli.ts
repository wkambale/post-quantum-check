import * as fs from "node:fs";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

import { runAudit } from "./audit.js";
import { DEFAULT_MAX_SCAN_FILES, scanCodebase } from "./auditors/codebase.js";
import { auditSsh } from "./auditors/ssh.js";
import { auditSystem } from "./auditors/system.js";
import { auditTlsEndpoints } from "./auditors/tls.js";
import type { AuditReport, Profile, Severity } from "./models.js";
import {
  PROFILES,
  SEVERITIES,
  VERSION,
  buildAuditReport,
  evaluateExitCode,
} from "./models.js";
import { CNSA2_MILESTONES, getPolicy } from "./policy.js";
import { renderReport } from "./reporters.js";
import type { SshKeygenMode } from "./ssh-keygen.js";
import {
  applySshKeygenPlan,
  buildSshKeygenPlan,
  renderSshKeygenPlan,
} from "./ssh-keygen.js";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  isTTY?: boolean;
  isStderrTTY?: boolean;
}

const HELP_TEXT = `Usage: post-quantum-check <command> [options]

Commands:
  policy                  Display active PQC migration baseline and CNSA 2.0 milestones
  system                  Audit local OpenSSL, OpenSSH, Node.js, and Go runtimes
  tls <host...>           Audit live TLS endpoints for TLS 1.3, X25519MLKEM768, AES-256-GCM
  ssh                     Audit local ~/.ssh keys, SSH config, and optional remote host KEX
  ssh-keygen              Generate cross-OS modern/hybrid SSH key plan (dry-run by default)
  scan [path]             Statically scan source code, infra configs, and manifests for CBOM
  audit [path]            Run combined audit across system, SSH, codebase, and optional TLS hosts

Common options:
  --profile hybrid|cnsa2  Target migration profile (default: hybrid)
  --format <fmt>          terminal, text, json, markdown, cyclonedx, or sarif
  --output <file>         Write report to file instead of stdout
  --no-color              Disable ANSI color output
  --verbose               Show all individual findings and file locations in terminal output
  -q, --quiet             Suppress live progress messages on stderr
  --allow-broad-scan      Allow recursively scanning home or broad system directories
  --max-files <n>         Maximum source and manifest files to scan (default: ${DEFAULT_MAX_SCAN_FILES})
  --fail-on <severity>    Exit 1 if any non-passing finding meets low|medium|high|critical
  --version               Show version and exit
  --help                  Show this help text
`;

function parseProfile(val: string | undefined): Profile {
  const v = (val ?? "hybrid").toLowerCase();
  if ((PROFILES as readonly string[]).includes(v)) {
    return v as Profile;
  }
  throw new Error(`Invalid profile '${val}'. Expected hybrid or cnsa2.`);
}

function parseSeverity(val: string | undefined): Severity | null {
  if (!val) return null;
  const v = val.toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(v)) {
    return v as Severity;
  }
  throw new Error(`Invalid severity '${val}'.`);
}

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};
  const boolFlags = new Set([
    "no-color",
    "verbose",
    "quiet",
    "allow-broad-scan",
    "apply",
    "force",
    "skip-system",
    "skip-ssh",
    "skip-scan",
    "help",
    "version",
  ]);
  const multiFlags = new Set(["hosts"]);

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i] ?? "";
    if (token === "-h" || token === "--help") {
      flags.help = true;
      continue;
    }
    if (token === "-v" || token === "--version") {
      flags.version = true;
      continue;
    }
    if (token === "-q" || token === "--quiet") {
      flags.quiet = true;
      continue;
    }
    if (token.startsWith("--")) {
      const name = token.slice(2);
      if (boolFlags.has(name)) {
        flags[name] = true;
      } else if (multiFlags.has(name)) {
        const list: string[] = [];
        while (i + 1 < argv.length && !(argv[i + 1] ?? "").startsWith("--")) {
          i += 1;
          list.push(argv[i] ?? "");
        }
        flags[name] = list;
      } else {
        const next = argv[i + 1];
        if (next === undefined) {
          throw new Error(`Missing value for flag --${name}`);
        }
        i += 1;
        flags[name] = next;
      }
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function strFlag(
  flags: Record<string, string | boolean | string[]>,
  name: string,
): string | undefined {
  const val = flags[name];
  return typeof val === "string" ? val : undefined;
}

function boolFlag(
  flags: Record<string, string | boolean | string[]>,
  name: string,
): boolean {
  return flags[name] === true;
}

function makeProgressLogger(
  flags: Record<string, string | boolean | string[]>,
  io: CliIo,
): ((message: string) => void) | undefined {
  if (boolFlag(flags, "quiet")) {
    return undefined;
  }
  const fmt = (strFlag(flags, "format") ?? "terminal").toLowerCase();
  const outputPath = strFlag(flags, "output");
  if (!io.isStderrTTY && !outputPath && fmt !== "terminal" && fmt !== "text") {
    return undefined;
  }
  return (message: string) => {
    io.stderr(`${message}\n`);
  };
}

function emitDone(
  progress: ((message: string) => void) | undefined,
  startedAtMs: number,
  outputPath: string | undefined,
): void {
  if (!progress) return;
  const elapsedSec = ((Date.now() - startedAtMs) / 1000).toFixed(1);
  if (outputPath) {
    progress(`Done in ${elapsedSec}s (report written to ${outputPath}).`);
  } else {
    progress(`Done in ${elapsedSec}s.\n`);
  }
}

function parseMaxFiles(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_MAX_SCAN_FILES;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 1) {
    throw new Error(
      `Invalid --max-files value '${raw}'. Expected a positive integer.`,
    );
  }
  return parsed;
}

function emitReport(
  report: AuditReport,
  flags: Record<string, string | boolean | string[]>,
  io: CliIo,
): void {
  const fmt = strFlag(flags, "format") ?? "terminal";
  const outputPath = strFlag(flags, "output");
  const useColor =
    !boolFlag(flags, "no-color") &&
    !outputPath &&
    !process.env.NO_COLOR &&
    Boolean(io.isTTY);
  const rendered = renderReport(
    report,
    fmt,
    useColor,
    boolFlag(flags, "verbose"),
  );
  if (outputPath) {
    fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
    fs.writeFileSync(outputPath, `${rendered}\n`, "utf8");
  } else {
    io.stdout(`${rendered}\n`);
  }
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = {
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
    isTTY: Boolean(process.stdout.isTTY),
    isStderrTTY: Boolean(process.stderr.isTTY),
  },
): Promise<number> {
  try {
    const { positionals, flags } = parseArgs(argv);
    if (boolFlag(flags, "version")) {
      io.stdout(`post-quantum-check ${VERSION}\n`);
      return 0;
    }
    const command = positionals[0];
    if (!command || boolFlag(flags, "help")) {
      io.stdout(HELP_TEXT);
      return 0;
    }

    if (command === "policy") {
      const profile = parseProfile(strFlag(flags, "profile"));
      const spec = getPolicy(profile);
      const fmt = strFlag(flags, "format") ?? "text";
      if (fmt === "json") {
        io.stdout(
          `${JSON.stringify(
            {
              tool: "post-quantum-check",
              tool_version: VERSION,
              ...spec,
              milestones: CNSA2_MILESTONES.map(([date, milestone]) => ({
                date,
                milestone,
              })),
            },
            null,
            2,
          )}\n`,
        );
      } else {
        const lines = [
          `post-quantum-check ${VERSION} policy: ${spec.profile}`,
          spec.description,
          "",
          `Minimum TLS version : ${spec.min_tls_version}`,
          `Preferred TLS groups: ${spec.preferred_tls_groups.join(", ")}`,
          `Preferred KEM       : ${spec.preferred_kem}`,
          `Preferred DSA       : ${spec.preferred_dsa}`,
          `Preferred symmetric : ${spec.preferred_symmetric.join(", ")}`,
          `Preferred SSH KEX   : ${spec.preferred_ssh_kex.join(", ")}`,
          "",
          "NSA CNSA 2.0 milestones:",
          ...CNSA2_MILESTONES.map(([d, m]) => `  - ${d}: ${m}`),
        ];
        io.stdout(`${lines.join("\n")}\n`);
      }
      return 0;
    }

    if (command === "system") {
      const profile = parseProfile(strFlag(flags, "profile"));
      const progress = makeProgressLogger(flags, io);
      const started = Date.now();
      progress?.("Auditing local system and runtimes...");
      const { findings, assets } = auditSystem(profile);
      const report = buildAuditReport(profile, findings, assets);
      emitDone(progress, started, strFlag(flags, "output"));
      emitReport(report, flags, io);
      return evaluateExitCode(report, parseSeverity(strFlag(flags, "fail-on")));
    }

    if (command === "tls") {
      const hosts = positionals.slice(1);
      if (hosts.length === 0) {
        io.stderr("Error: tls command requires at least one hostname.\n");
        return 2;
      }
      const profile = parseProfile(strFlag(flags, "profile"));
      const progress = makeProgressLogger(flags, io);
      const started = Date.now();
      progress?.(`Probing ${hosts.length} live TLS endpoint(s)...`);
      const timeoutSec = Number.parseFloat(strFlag(flags, "timeout") ?? "8");
      const { findings, assets } = await auditTlsEndpoints(hosts, {
        profile,
        timeoutMs: Math.max(500, Math.round(timeoutSec * 1000)),
        caFile: strFlag(flags, "ca-file") ?? null,
      });
      const report = buildAuditReport(profile, findings, assets);
      emitDone(progress, started, strFlag(flags, "output"));
      emitReport(report, flags, io);
      return evaluateExitCode(report, parseSeverity(strFlag(flags, "fail-on")));
    }

    if (command === "ssh") {
      const profile = parseProfile(strFlag(flags, "profile"));
      const progress = makeProgressLogger(flags, io);
      const started = Date.now();
      progress?.("Auditing SSH keys and configuration...");
      const port = Number.parseInt(strFlag(flags, "port") ?? "22", 10);
      const { findings, assets } = await auditSsh({
        profile,
        sshDir: strFlag(flags, "ssh-dir"),
        host: strFlag(flags, "host") ?? null,
        port,
      });
      const report = buildAuditReport(profile, findings, assets);
      emitDone(progress, started, strFlag(flags, "output"));
      emitReport(report, flags, io);
      return evaluateExitCode(report, parseSeverity(strFlag(flags, "fail-on")));
    }

    if (command === "ssh-keygen") {
      const mode = (strFlag(flags, "mode") ?? "auto") as SshKeygenMode;
      const plan = buildSshKeygenPlan({
        mode,
        keyPath: strFlag(flags, "output"),
        comment: strFlag(flags, "comment") ?? "post-quantum-check",
      });
      if (boolFlag(flags, "apply")) {
        const created = applySshKeygenPlan(plan, {
          force: boolFlag(flags, "force"),
        });
        io.stdout(`Created SSH keypair at ${created} and ${created}.pub\n`);
        return 0;
      }
      io.stdout(`${renderSshKeygenPlan(plan)}\n`);
      return 0;
    }

    if (command === "scan") {
      const targetPath = positionals[1] ?? ".";
      const profile = parseProfile(strFlag(flags, "profile"));
      const progress = makeProgressLogger(flags, io);
      const started = Date.now();
      progress?.(`Scanning codebase (${path.resolve(targetPath)})...`);
      const { findings, assets } = scanCodebase(targetPath, profile, {
        allowBroadScan: boolFlag(flags, "allow-broad-scan"),
        maxFiles: parseMaxFiles(strFlag(flags, "max-files")),
      });
      const report = buildAuditReport(profile, findings, assets);
      emitDone(progress, started, strFlag(flags, "output"));
      emitReport(report, flags, io);
      return evaluateExitCode(report, parseSeverity(strFlag(flags, "fail-on")));
    }

    if (command === "audit") {
      const targetPath = positionals[1] ?? ".";
      const profile = parseProfile(strFlag(flags, "profile"));
      const progress = makeProgressLogger(flags, io);
      const started = Date.now();
      const hostsFlag = flags.hosts;
      const hosts = Array.isArray(hostsFlag) ? hostsFlag : [];
      const timeoutSec = Number.parseFloat(strFlag(flags, "timeout") ?? "8");
      const sshPort = Number.parseInt(strFlag(flags, "ssh-port") ?? "22", 10);
      const report = await runAudit({
        path: targetPath,
        hosts,
        profile,
        includeSystem: !boolFlag(flags, "skip-system"),
        includeSsh: !boolFlag(flags, "skip-ssh"),
        includeScan: !boolFlag(flags, "skip-scan"),
        allowBroadScan: boolFlag(flags, "allow-broad-scan"),
        maxFiles: parseMaxFiles(strFlag(flags, "max-files")),
        sshDir: strFlag(flags, "ssh-dir"),
        sshHost: strFlag(flags, "ssh-host") ?? null,
        sshPort,
        tlsTimeoutMs: Math.max(500, Math.round(timeoutSec * 1000)),
        caFile: strFlag(flags, "ca-file") ?? null,
        onStep: progress,
      });
      emitDone(progress, started, strFlag(flags, "output"));
      emitReport(report, flags, io);
      return evaluateExitCode(report, parseSeverity(strFlag(flags, "fail-on")));
    }

    io.stderr(
      `Unknown command '${command}'. Run 'post-quantum-check --help'.\n`,
    );
    return 2;
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }
}

function isCliEntrypoint(): boolean {
  const argv1 = process.argv[1];
  if (typeof argv1 !== "string") {
    return false;
  }
  try {
    const real = fs.realpathSync(argv1);
    return import.meta.url === pathToFileURL(real).href;
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(argv1)).href;
  }
}

if (isCliEntrypoint()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
