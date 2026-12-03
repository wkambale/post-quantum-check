import { describe, expect, it } from "vitest";

import {
  CNSA2_MILESTONES,
  VERSION,
  assessAlgorithm,
  buildAuditReport,
  computeReadinessScore,
  createFinding,
  evaluateExitCode,
  getPolicy,
  hasFailures,
  parseSemver,
  redactMetadata,
  redactSensitiveText,
  severityMeetsThreshold,
  versionAtLeast,
} from "../src/index.js";

describe("models and secret redaction", () => {
  it("redacts PEM private keys and sensitive metadata keys", () => {
    const pem =
      "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPERSECRET\n-----END OPENSSH PRIVATE KEY-----";
    expect(redactSensitiveText(`leaked: ${pem}`)).toBe(
      "leaked: <redacted-private-key>",
    );

    const meta = redactMetadata({
      private_key: "secret-val",
      apiKey: "tok",
      nested: { password: "pw", note: `pem=${pem}` },
      items: [pem, 123],
      safe: "ok",
    });
    expect(meta.private_key).toBe("<redacted>");
    expect(meta.apiKey).toBe("<redacted>");
    expect((meta.nested as Record<string, unknown>).password).toBe(
      "<redacted>",
    );
    expect((meta.nested as Record<string, unknown>).note).toBe(
      "pem=<redacted-private-key>",
    );
    expect((meta.items as unknown[])[0]).toBe("<redacted-private-key>");
    expect(meta.safe).toBe("ok");

    // Depth guard
    expect(redactMetadata({ a: 1 }, 6)).toEqual({});
  });

  it("scores reports and evaluates exit codes deterministically", () => {
    const f1 = createFinding({
      id: "T1",
      title: "Critical fail",
      category: "codebase",
      severity: "critical",
      status: "fail",
      urgency: "hndl_immediate",
      target: "a.py",
      message: "Bad hash",
      remediation: "Use SHA-384",
    });
    const f2 = createFinding({
      id: "T2",
      title: "High warn",
      category: "tls",
      severity: "high",
      status: "warn",
      urgency: "hndl_immediate",
      target: "api.example.com",
      message: "Classical KEX",
      remediation: "Enable X25519MLKEM768",
    });
    const f3 = createFinding({
      id: "T3",
      title: "Medium warn",
      category: "ssh",
      severity: "medium",
      status: "warn",
      urgency: "hygiene",
      target: "ssh",
      message: "Note",
      remediation: "Fix",
    });
    const f4 = createFinding({
      id: "T4",
      title: "Low warn",
      category: "ssh",
      severity: "low",
      status: "warn",
      urgency: "hygiene",
      target: "ssh",
      message: "Low",
      remediation: "Fix",
    });
    const fPass = createFinding({
      id: "T5",
      title: "Pass",
      category: "system",
      severity: "info",
      status: "pass",
      urgency: "compliant",
      target: "sys",
      message: "OK",
      remediation: "None required.",
    });

    expect(computeReadinessScore([])).toBe(100);
    const report = buildAuditReport("hybrid", [f1, f2, f3, f4, fPass], []);
    expect(report.tool_version).toBe(VERSION);
    expect(report.summary.readiness_score).toBe(100 - 25 - 15 - 8 - 3);
    expect(severityMeetsThreshold("high", "medium")).toBe(true);
    expect(severityMeetsThreshold("low", "high")).toBe(false);
    expect(hasFailures(report, "critical")).toBe(true);
    expect(evaluateExitCode(report, "high")).toBe(1);
    expect(evaluateExitCode(report, null)).toBe(0);
  });
});

describe("policy engine", () => {
  it("evaluates versions and algorithms across hybrid and cnsa2 profiles", () => {
    expect(getPolicy("hybrid").preferred_kem).toBe("ML-KEM-768");
    expect(getPolicy("cnsa2").preferred_kem).toBe("ML-KEM-1024");
    expect(CNSA2_MILESTONES.length).toBeGreaterThanOrEqual(4);

    expect(parseSemver("OpenSSL 3.5.9")).toEqual([3, 5, 9]);
    expect(parseSemver("no-version")).toEqual([0, 0, 0]);
    expect(versionAtLeast([3, 5, 0], [3, 5, 0])).toBe(true);
    expect(versionAtLeast([3, 4, 9], [3, 5, 0])).toBe(false);
    expect(versionAtLeast([4, 0, 0], [3, 5, 0])).toBe(true);

    expect(assessAlgorithm("MD5").severity).toBe("critical");
    expect(assessAlgorithm("AES-256-GCM").status).toBe("pass");
    expect(assessAlgorithm("AES-128-CBC").status).toBe("warn");
    expect(assessAlgorithm("X25519MLKEM768", "hybrid").status).toBe("pass");
    expect(assessAlgorithm("X25519MLKEM768", "cnsa2").status).toBe("warn");
    expect(assessAlgorithm("SecP384r1MLKEM1024", "cnsa2").status).toBe("pass");
    expect(assessAlgorithm("ML-KEM-768", "hybrid").status).toBe("pass");
    expect(assessAlgorithm("ML-KEM-768", "cnsa2").status).toBe("warn");
    expect(assessAlgorithm("ML-DSA-65", "cnsa2").recommended_replacement).toBe(
      "ML-DSA-87",
    );
    expect(assessAlgorithm("RSA-2048").status).toBe("fail");
    expect(assessAlgorithm("CUSTOM-ALGO").status).toBe("warn");
  });
});
