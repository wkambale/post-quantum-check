import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { describe, expect, it } from "vitest";

import { runCli } from "../src/cli.js";
import {
  buildAuditReport,
  createFinding,
  renderCycloneDx,
  renderJson,
  renderMarkdown,
  renderReport,
  renderSarif,
  renderTerminal,
  runAudit,
} from "../src/index.js";

function sampleReport() {
  const pemCanary =
    "-----BEGIN PRIVATE KEY-----\nCANARY_SECRET_12345\n-----END PRIVATE KEY-----";
  return buildAuditReport(
    "hybrid",
    [
      createFinding({
        id: "CODE-LEGACY-HASH",
        title: "Weak legacy hash",
        category: "codebase",
        severity: "critical",
        status: "fail",
        urgency: "hndl_immediate",
        target: "app.ts",
        location: "app.ts:9",
        message: `Found md5 with ${pemCanary}`,
        remediation: "Use SHA-384.",
        metadata: { private_key: "CANARY_SECRET_12345" },
      }),
      createFinding({
        id: "DEP-NODE-ENGINE",
        title: "Old node engine",
        category: "dependency",
        severity: "medium",
        status: "warn",
        urgency: "transition_soon",
        target: "package.json",
        location: "package.json",
        message: "Node 20 | upgrade soon.",
        remediation: "Upgrade to Node 24.7+.",
      }),
      createFinding({
        id: "TLS-NOTE",
        title: "Low note",
        category: "tls",
        severity: "low",
        status: "warn",
        urgency: "hygiene",
        target: "api.example.com",
        message: "Optional note.",
        remediation: "Prefer AES-256-GCM.",
      }),
      createFinding({
        id: "CODE-PQC-READY",
        title: "PQC ready",
        category: "codebase",
        severity: "info",
        status: "pass",
        urgency: "compliant",
        target: "pqc.ts",
        location: "pqc.ts:2",
        message: "Using X25519MLKEM768.",
        remediation: "None required.",
      }),
    ],
    [
      {
        name: "MD5/SHA-1",
        asset_type: "algorithm",
        primitive: "hash",
        location: "app.ts:9",
        quantum_safe: false,
        hybrid: false,
        recommended_replacement: "SHA-384",
      },
      {
        name: "X25519MLKEM768",
        asset_type: "protocol",
        primitive: "tls-kex",
        location: "api.example.com:443",
        quantum_safe: true,
        hybrid: true,
        recommended_replacement: null,
      },
      {
        name: `id_ed25519 ${pemCanary}`,
        asset_type: "ssh-key",
        primitive: "ssh-signature",
        location: `~/.ssh/id_ed25519.pub ${pemCanary}`,
        quantum_safe: false,
        hybrid: false,
        recommended_replacement: "ssh-mldsa44-ed25519@openssh.com",
      },
      {
        name: "AES-256-GCM",
        asset_type: "algorithm",
        primitive: "symmetric",
        location: "pqc.ts:10",
        quantum_safe: true,
        hybrid: false,
        recommended_replacement: null,
      },
    ],
    { generatedAt: "2026-12-03T12:00:00Z" },
  );
}

describe("reporters and secret-redaction invariants", () => {
  it("renders all five formats without leaking canary secrets", () => {
    const report = sampleReport();

    const outputs = [
      renderTerminal(report, true),
      renderTerminal(report, false),
      renderJson(report),
      renderMarkdown(report),
      renderCycloneDx(report),
      renderSarif(report),
    ];

    for (const out of outputs) {
      expect(out).not.toContain("CANARY_SECRET_12345");
    }

    expect(outputs[0]).toContain("\x1b[");
    expect(outputs[1]).not.toContain("\x1b[");
    expect(outputs[3]).toContain("# Post-Quantum Check report");
    expect(outputs[3]).toContain("Node 20 \\| upgrade soon.");

    const cdx = JSON.parse(outputs[4]!);
    expect(cdx.bomFormat).toBe("CycloneDX");
    expect(cdx.specVersion).toBe("1.6");
    expect(cdx.components).toHaveLength(4);

    const sarif = JSON.parse(outputs[5]!);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results).toHaveLength(3);
    expect(sarif.runs[0].results[0].level).toBe("error");
    expect(
      sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine,
    ).toBe(9);

    expect(renderReport(report, "text", true)).not.toContain("\x1b[");
    expect(() => renderReport(report, "xml")).toThrow(
      /Unsupported report format/,
    );

    const empty = buildAuditReport("cnsa2", [], []);
    expect(renderTerminal(empty, false)).toContain("No findings recorded.");
    expect(renderMarkdown(empty)).toContain("No findings recorded.");
  });

  it("groups repeated codebase findings in concise mode and expands them in verbose mode", () => {
    const repeated = Array.from({ length: 7 }, (_, i) =>
      createFinding({
        id: "CODE-LEGACY-HASH",
        title: "Weak legacy hash algorithm (MD5 or SHA-1)",
        category: "codebase",
        severity: "critical",
        status: "fail",
        urgency: "hndl_immediate",
        target: `mod_${i}.ts`,
        location: `mod_${i}.ts:5`,
        message: "Detected MD5.",
        remediation: "Use SHA-384.",
      }),
    );
    repeated.push(
      createFinding({
        id: "CODE-PQC-READY",
        title: "Post-quantum primitive detected",
        category: "codebase",
        severity: "info",
        status: "pass",
        urgency: "compliant",
        target: "pqc.ts",
        location: "pqc.ts:1",
        message: "Detected X25519MLKEM768.",
        remediation: "None required.",
      }),
      createFinding({
        id: "SCAN-SKIPPED-BROAD-PATH",
        title: "Skipped broad scan",
        category: "codebase",
        severity: "info",
        status: "skip",
        urgency: "hygiene",
        target: "/home/user",
        message: "Skipped broad path.",
        remediation: "Pass a project path.",
      }),
    );
    const report = buildAuditReport("hybrid", repeated, []);
    expect(report.summary.readiness_score).toBe(75);

    const concise = renderTerminal(report, false, false);
    expect(concise).toContain("1. Codebase findings");
    expect(concise).toContain("(7 occurrences)");
    expect(concise).toContain("(+2 more)");
    expect(concise).toContain("(1 location)");
    expect(concise).toContain("Priority next steps (HNDL first):");
    expect(concise).toContain("Tip: Re-run with --verbose");

    const verbose = renderTerminal(report, false, true);
    expect(verbose).toContain("mod_6.ts:5");
    expect(verbose).not.toContain("Tip: Re-run with --verbose");
  });
});

describe("runAudit and CLI end-to-end", () => {
  it("aggregates all layers via runAudit and executes CLI subcommands", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pqc-cli-"));
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    fs.writeFileSync(path.join(repo, "bad.js"), "crypto.createHash('md5');\n");
    const sshDir = path.join(tmp, "ssh");
    fs.mkdirSync(sshDir);
    fs.writeFileSync(
      path.join(sshDir, "id_ed25519.pub"),
      "ssh-ed25519 AAAA test@host\n",
    );

    const combined = await runAudit({
      path: repo,
      hosts: ["api.example.com"],
      sshDir,
      sshHost: "bastion.example.com",
      runner: () => ({ returncode: 1, stdout: "", stderr: "" }),
      tlsProber: async (host, port) => ({
        host,
        port,
        connected: true,
        protocol: "TLSv1.3",
        cipher: "TLS_AES_256_GCM_SHA384",
        key_exchange_group: "X25519MLKEM768",
        probe_method: "openssl",
      }),
      sshProber: async (host, port) => ({
        host,
        port,
        connected: true,
        banner: "SSH-2.0-OpenSSH_10.5",
        kex_algorithms: ["mlkem768x25519-sha256"],
        ciphers_c2s: ["aes256-gcm@openssh.com"],
      }),
    });
    expect(combined.findings.some((f) => f.id === "CODE-LEGACY-HASH")).toBe(
      true,
    );
    expect(combined.findings.some((f) => f.id === "TLS-KEX-PQC")).toBe(true);
    expect(combined.findings.some((f) => f.id === "SSH-HOST-HYBRID-KEX")).toBe(
      true,
    );

    const makeIo = () => {
      let stdout = "";
      let stderr = "";
      return {
        io: {
          stdout: (s: string) => {
            stdout += s;
          },
          stderr: (s: string) => {
            stderr += s;
          },
          isTTY: false,
        },
        getStdout: () => stdout,
        getStderr: () => stderr,
      };
    };

    const ver = makeIo();
    expect(await runCli(["--version"], ver.io)).toBe(0);
    expect(ver.getStdout()).toContain("post-quantum-check 0.1.1");

    const help = makeIo();
    expect(await runCli(["--help"], help.io)).toBe(0);
    expect(help.getStdout()).toContain("Usage: post-quantum-check");

    const polJson = makeIo();
    expect(
      await runCli(
        ["policy", "--profile", "cnsa2", "--format", "json"],
        polJson.io,
      ),
    ).toBe(0);
    expect(JSON.parse(polJson.getStdout()).preferred_kem).toBe("ML-KEM-1024");

    const polTxt = makeIo();
    expect(await runCli(["policy"], polTxt.io)).toBe(0);
    expect(polTxt.getStdout()).toContain("X25519MLKEM768");

    const keygen = makeIo();
    expect(await runCli(["ssh-keygen", "--mode", "ed25519"], keygen.io)).toBe(
      0,
    );
    expect(keygen.getStdout()).toContain("Dry-run only");

    const sarifOut = path.join(tmp, "out", "report.sarif");
    const scanIo = makeIo();
    const scanRc = await runCli(
      [
        "scan",
        repo,
        "--format",
        "sarif",
        "--output",
        sarifOut,
        "--fail-on",
        "high",
      ],
      scanIo.io,
    );
    expect(scanRc).toBe(1);
    expect(JSON.parse(fs.readFileSync(sarifOut, "utf8")).version).toBe("2.1.0");

    const auditIo = makeIo();
    const auditRc = await runCli(
      [
        "audit",
        repo,
        "--skip-system",
        "--skip-ssh",
        "--format",
        "cyclonedx",
        "--no-color",
      ],
      auditIo.io,
    );
    expect(auditRc).toBe(0);
    expect(JSON.parse(auditIo.getStdout()).bomFormat).toBe("CycloneDX");

    const sshIo = makeIo();
    expect(
      await runCli(["ssh", "--ssh-dir", sshDir, "--format", "json"], sshIo.io),
    ).toBe(0);

    const sysIo = makeIo();
    expect(await runCli(["system", "--format", "json"], sysIo.io)).toBe(0);

    const tlsErr = makeIo();
    expect(await runCli(["tls"], tlsErr.io)).toBe(2);

    const badCmd = makeIo();
    expect(await runCli(["bogus"], badCmd.io)).toBe(2);

    const badProf = makeIo();
    expect(await runCli(["policy", "--profile", "invalid"], badProf.io)).toBe(
      2,
    );

    const badSev = makeIo();
    expect(await runCli(["scan", repo, "--fail-on", "bogus"], badSev.io)).toBe(
      2,
    );

    const missingVal = makeIo();
    expect(await runCli(["policy", "--profile"], missingVal.io)).toBe(2);

    const auditHosts = makeIo();
    expect(
      await runCli(
        [
          "audit",
          repo,
          "--skip-system",
          "--skip-ssh",
          "--hosts",
          "127.0.0.1:1",
          "--timeout",
          "0.5",
          "--format",
          "json",
        ],
        auditHosts.io,
      ),
    ).toBe(0);

    // Terminal progress, --quiet, --verbose, broad-path skip in audit, and broad-path refusal in scan
    const termProgress = makeIo();
    expect(
      await runCli(
        [
          "audit",
          repo,
          "--skip-system",
          "--skip-ssh",
          "--format",
          "terminal",
          "--no-color",
        ],
        termProgress.io,
      ),
    ).toBe(0);
    expect(termProgress.getStderr()).toContain("[1/1] Scanning codebase");
    expect(termProgress.getStdout()).toContain("1. Codebase findings");

    const quietVerbose = makeIo();
    expect(
      await runCli(
        [
          "audit",
          repo,
          "--skip-system",
          "--skip-ssh",
          "--format",
          "terminal",
          "--no-color",
          "--quiet",
          "--verbose",
        ],
        quietVerbose.io,
      ),
    ).toBe(0);
    expect(quietVerbose.getStderr()).toBe("");
    expect(quietVerbose.getStdout()).not.toContain(
      "Tip: Re-run with --verbose",
    );

    const broadAuditSteps: string[] = [];
    const broadAudit = await runAudit({
      path: os.homedir(),
      includeSystem: false,
      includeSsh: false,
      onStep: (m) => broadAuditSteps.push(m),
    });
    expect(
      broadAudit.findings.some((f) => f.id === "SCAN-SKIPPED-BROAD-PATH"),
    ).toBe(true);
    expect(
      broadAuditSteps.some((s) => s.includes("Skipping codebase scan")),
    ).toBe(true);

    const broadScan = makeIo();
    expect(await runCli(["scan", os.homedir(), "--quiet"], broadScan.io)).toBe(
      2,
    );
    expect(broadScan.getStderr()).toContain("Refusing to recursively scan");

    const badMaxFiles = makeIo();
    expect(
      await runCli(["scan", repo, "--max-files", "0"], badMaxFiles.io),
    ).toBe(2);
  });
});
