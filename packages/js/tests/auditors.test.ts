import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

import { describe, expect, it } from "vitest";

import {
  applySshKeygenPlan,
  auditSsh,
  auditSystem,
  auditTlsEndpoints,
  buildSshKeygenPlan,
  defaultCommandRunner,
  evaluateSshHostProbe,
  evaluateTlsProbe,
  isBroadSystemPath,
  parseHostTarget,
  parseOpenSslSClientOutput,
  parseSshKexInitPayload,
  probeSshHost,
  probeTlsNode,
  probeTlsOpenSsl,
  renderSshKeygenPlan,
  scanCodebase,
} from "../src/index.js";
import type { CommandResult } from "../src/index.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function buildMockKexInitPacket(kexList: string, cipherList: string): Buffer {
  const encodeNameList = (s: string): Buffer => {
    const body = Buffer.from(s, "ascii");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(body.length, 0);
    return Buffer.concat([len, body]);
  };
  const cookie = Buffer.alloc(16, 1);
  const payload = Buffer.concat([
    Buffer.from([20]),
    cookie,
    encodeNameList(kexList),
    encodeNameList("ssh-ed25519"),
    encodeNameList(cipherList),
    encodeNameList(cipherList),
  ]);
  const padLen = 8 - ((payload.length + 5) % 8) + 8;
  const padding = Buffer.alloc(padLen, 0);
  const pktLen = payload.length + padLen + 1;
  const header = Buffer.alloc(5);
  header.writeUInt32BE(pktLen, 0);
  header[4] = padLen;
  return Buffer.concat([header, payload, padding]);
}

describe("system auditor", () => {
  it("passes on modern PQC toolchains and flags legacy versions", () => {
    const modernRunner = (argv: readonly string[]): CommandResult | null => {
      if (argv[0] === "openssl" && argv[1] === "version") {
        return {
          returncode: 0,
          stdout: "OpenSSL 3.5.9 1 Jan 2026\n",
          stderr: "",
        };
      }
      if (argv[0] === "openssl") {
        return { returncode: 0, stdout: "ML-KEM-768\n", stderr: "" };
      }
      if (argv[0] === "ssh" && argv[1] === "-V") {
        return {
          returncode: 0,
          stdout: "",
          stderr: "OpenSSH_10.5p1, OpenSSL 3.5.9\n",
        };
      }
      if (argv[0] === "ssh") {
        return { returncode: 0, stdout: "mlkem768x25519-sha256\n", stderr: "" };
      }
      if (argv[0] === "go") {
        return {
          returncode: 0,
          stdout: "go version go1.25.0 darwin/arm64\n",
          stderr: "",
        };
      }
      return null;
    };

    const modern = auditSystem("hybrid", {
      runner: modernRunner,
      nodeVersion: "v24.10.0",
      nodeNativePqc: true,
    });
    expect(modern.findings.every((f) => f.status === "pass")).toBe(true);

    const legacyRunner = (argv: readonly string[]): CommandResult | null => {
      if (argv[0] === "openssl") return null;
      if (argv[0] === "ssh" && argv[1] === "-V") {
        return { returncode: 0, stdout: "", stderr: "OpenSSH_9.6p1\n" };
      }
      if (argv[0] === "ssh") {
        return { returncode: 0, stdout: "curve25519-sha256\n", stderr: "" };
      }
      if (argv[0] === "go") {
        return {
          returncode: 0,
          stdout: "go version go1.22.1 linux/amd64\n",
          stderr: "",
        };
      }
      return null;
    };
    const legacy = auditSystem("hybrid", {
      runner: legacyRunner,
      nodeVersion: "v22.12.0",
      nodeNativePqc: false,
    });
    const byId = Object.fromEntries(legacy.findings.map((f) => [f.id, f]));
    expect(byId["SYS-NODE-PQC"]?.status).toBe("warn");
    expect(byId["SYS-OPENSSL-MISSING"]?.status).toBe("skip");
    expect(byId["SYS-OPENSSH-HYBRID-KEX"]?.status).toBe("fail");
    expect(byId["SYS-GO-PQC"]?.status).toBe("warn");
  });
});

describe("TLS auditor", () => {
  it("parses targets, OpenSSL 3.5 s_client output, and evaluates all TLS states", async () => {
    expect(parseHostTarget("https://api.example.com:8443/v1")).toEqual({
      host: "api.example.com",
      port: 8443,
    });
    expect(parseHostTarget("example.com")).toEqual({
      host: "example.com",
      port: 443,
    });
    expect(parseHostTarget("example.com:9443")).toEqual({
      host: "example.com",
      port: 9443,
    });

    const sClientOut = [
      "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384",
      "Negotiated TLS1.3 group: X25519MLKEM768",
    ].join("\n");
    expect(parseOpenSslSClientOutput(sClientOut)).toEqual({
      protocol: "TLSv1.3",
      cipher: "TLS_AES_256_GCM_SHA384",
      key_exchange_group: "X25519MLKEM768",
    });

    const probed = probeTlsOpenSsl("api.example.com", 443, 3000, null, () => ({
      returncode: 0,
      stdout: sClientOut,
      stderr: "",
    }));
    expect(probed?.key_exchange_group).toBe("X25519MLKEM768");

    const passEval = evaluateTlsProbe(probed!, "hybrid");
    expect(passEval.findings.every((f) => f.status === "pass")).toBe(true);

    const cnsaWarn = evaluateTlsProbe(probed!, "cnsa2");
    expect(
      cnsaWarn.findings.some((f) => f.id === "TLS-KEX-PROFILE-MISMATCH"),
    ).toBe(true);

    const failEval = evaluateTlsProbe(
      {
        host: "legacy.example.com",
        port: 443,
        connected: true,
        protocol: "TLSv1.1",
        cipher: "TLS_AES_128_GCM_SHA256",
        key_exchange_group: "X25519",
        probe_method: "openssl",
      },
      "cnsa2",
    );
    expect(failEval.findings.some((f) => f.id === "TLS-PROTOCOL-LEGACY")).toBe(
      true,
    );
    expect(
      failEval.findings.some((f) => f.id === "TLS-KEX-CLASSICAL-ONLY"),
    ).toBe(true);
    expect(
      failEval.findings.some((f) => f.id === "TLS-CIPHER-BELOW-AES256"),
    ).toBe(true);

    const tls12Eval = evaluateTlsProbe(
      {
        host: "mid.example.com",
        port: 443,
        connected: true,
        protocol: "TLSv1.2",
        cipher: "TLS_AES_256_GCM_SHA384",
        key_exchange_group: null,
        probe_method: "node-tls",
      },
      "hybrid",
    );
    expect(tls12Eval.findings.some((f) => f.id === "TLS-PROTOCOL-TLS12")).toBe(
      true,
    );

    const disconn = evaluateTlsProbe({
      host: "down.example.com",
      port: 443,
      connected: false,
      protocol: null,
      cipher: null,
      key_exchange_group: null,
      probe_method: "node-tls",
      error: "ECONNREFUSED",
    });
    expect(disconn.findings[0]?.id).toBe("TLS-CONNECT-FAILED");

    const audited = await auditTlsEndpoints(["api.example.com"], {
      prober: async (host, port) => ({
        host,
        port,
        connected: true,
        protocol: "TLSv1.3",
        cipher: "TLS_AES_256_GCM_SHA384",
        key_exchange_group: "X25519MLKEM768",
        probe_method: "openssl",
      }),
    });
    expect(audited.findings.some((f) => f.id === "TLS-KEX-PQC")).toBe(true);

    // Exercise defaultCommandRunner missing binary + probeTlsNode error path + fallback
    expect(defaultCommandRunner(["nonexistent-pqc-binary-xyz"])).toBeNull();
    const closedSrv = net.createServer();
    await new Promise<void>((resolve) =>
      closedSrv.listen(0, "127.0.0.1", resolve),
    );
    const closedPort = (closedSrv.address() as net.AddressInfo).port;
    closedSrv.close();

    const nodeErr = await probeTlsNode("127.0.0.1", closedPort, 1000, null);
    expect(nodeErr.connected).toBe(false);
    expect(nodeErr.probe_method).toBe("node-tls");

    const fallbackAudit = await auditTlsEndpoints([`127.0.0.1:${closedPort}`], {
      timeoutMs: 1000,
      runner: () => null,
    });
    expect(
      fallbackAudit.findings.some((f) => f.id === "TLS-CONNECT-FAILED"),
    ).toBe(true);

    const sshClosed = await probeSshHost("127.0.0.1", closedPort, 1000);
    expect(sshClosed.connected).toBe(false);
  });
});

describe("SSH auditor and keygen helper", () => {
  it("parses RFC 4253 KEXINIT via loopback socket and audits ~/.ssh", async () => {
    expect(parseSshKexInitPayload(Buffer.from([1, 2, 3]))).toBeNull();

    const packet = buildMockKexInitPacket(
      "mlkem768x25519-sha256,curve25519-sha256",
      "aes256-gcm@openssh.com",
    );
    const server = net.createServer((socket) => {
      socket.write("SSH-2.0-OpenSSH_10.5\r\n");
      socket.once("data", () => {
        socket.write(packet);
      });
    });

    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const addr = server.address() as net.AddressInfo;
    try {
      const probed = await probeSshHost("127.0.0.1", addr.port, 3000);
      expect(probed.connected).toBe(true);
      expect(probed.kex_algorithms).toContain("mlkem768x25519-sha256");
      expect(probed.ciphers_c2s).toContain("aes256-gcm@openssh.com");

      const okEval = evaluateSshHostProbe(probed);
      expect(okEval.findings.every((f) => f.status === "pass")).toBe(true);
    } finally {
      server.close();
    }

    const badEval = evaluateSshHostProbe({
      host: "old.example.com",
      port: 22,
      connected: true,
      banner: "SSH-2.0-OpenSSH_8.9",
      kex_algorithms: ["curve25519-sha256"],
      ciphers_c2s: ["aes128-ctr"],
    });
    expect(
      badEval.findings.some((f) => f.id === "SSH-HOST-CLASSICAL-KEX"),
    ).toBe(true);
    expect(
      badEval.findings.some((f) => f.id === "SSH-HOST-NO-AES256-GCM"),
    ).toBe(true);

    const downEval = evaluateSshHostProbe({
      host: "down.example.com",
      port: 22,
      connected: false,
      banner: null,
      kex_algorithms: [],
      ciphers_c2s: [],
      error: "timeout",
    });
    expect(downEval.findings[0]?.id).toBe("SSH-HOST-UNREACHABLE");

    const sshDir = makeTempDir("pqc-ssh-");
    fs.writeFileSync(
      path.join(sshDir, "id_mldsa.pub"),
      "ssh-mldsa44-ed25519@openssh.com AAAA user@host\n",
    );
    fs.writeFileSync(
      path.join(sshDir, "id_ed25519.pub"),
      "ssh-ed25519 AAAA user@host\n",
    );
    fs.writeFileSync(
      path.join(sshDir, "id_rsa.pub"),
      "ssh-rsa AAAA user@host\n",
    );
    fs.writeFileSync(
      path.join(sshDir, "id_dsa.pub"),
      "ssh-dss AAAA user@host\n",
    );
    fs.writeFileSync(
      path.join(sshDir, "config"),
      "Host *\n  KexAlgorithms curve25519-sha256\n",
    );

    const localRes = await auditSsh({ sshDir });
    const ids = new Set(localRes.findings.map((f) => f.id));
    expect(ids.has("SSH-KEY-HYBRID-PQC")).toBe(true);
    expect(ids.has("SSH-KEY-ED25519")).toBe(true);
    expect(ids.has("SSH-KEY-RSA")).toBe(true);
    expect(ids.has("SSH-KEY-DSA")).toBe(true);
    expect(ids.has("SSH-CONFIG-CLASSICAL-KEX")).toBe(true);

    // Keygen planner & dry-run / overwrite guard
    const hybridPlan = buildSshKeygenPlan({
      mode: "auto",
      keyPath: path.join(sshDir, "new_key"),
      runner: () => ({
        returncode: 0,
        stdout: "ssh-mldsa44-ed25519@openssh.com\n",
        stderr: "",
      }),
    });
    expect(hybridPlan.key_type).toBe("mldsa44-ed25519");
    expect(renderSshKeygenPlan(hybridPlan)).toContain("Dry-run only");

    const fallbackPlan = buildSshKeygenPlan({
      mode: "auto",
      keyPath: path.join(sshDir, "fallback_key"),
      runner: () => ({ returncode: 0, stdout: "ssh-ed25519\n", stderr: "" }),
    });
    expect(fallbackPlan.key_type).toBe("ed25519");

    const created = applySshKeygenPlan(fallbackPlan, {
      runner: () => {
        fs.writeFileSync(fallbackPlan.key_path, "dummy");
        return { returncode: 0, stdout: "", stderr: "" };
      },
    });
    expect(created).toBe(fallbackPlan.key_path);
    expect(() => applySshKeygenPlan(fallbackPlan)).toThrow(
      /Refusing to overwrite/,
    );
    expect(() =>
      applySshKeygenPlan(fallbackPlan, {
        force: true,
        runner: () => ({ returncode: 1, stdout: "", stderr: "boom" }),
      }),
    ).toThrow(/ssh-keygen failed/);
  });
});

describe("codebase scanner", () => {
  it("detects vulnerable patterns, manifests, ignores, and PQC-ready usage", () => {
    const dir = makeTempDir("pqc-code-");
    fs.writeFileSync(
      path.join(dir, "legacy.py"),
      [
        "hashlib.md5(b'1')",
        "modes.ECB()",
        "modes.CBC(iv)",
        "rsa.generate_private_key(65537, 2048)",
        "X25519PrivateKey.generate()",
        "Ed25519PrivateKey.generate()",
        "ssl.PROTOCOL_TLSv1_1",
        "hashlib.sha1(b'x')  # post-quantum-check: ignore",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(dir, "modern.ts"),
      "const g = 'X25519MLKEM768';\n",
    );
    fs.writeFileSync(
      path.join(dir, "nginx.conf"),
      "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n",
    );
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({
        engines: { node: ">=20.0.0" },
        dependencies: { "node-forge": "^1.3.1" },
      }),
    );
    fs.writeFileSync(
      path.join(dir, "pyproject.toml"),
      'dependencies = ["cryptography>=42.0.0"]\n',
    );
    fs.writeFileSync(path.join(dir, "go.mod"), "module x\n\ngo 1.22\n");
    fs.writeFileSync(path.join(dir, "Dockerfile"), "FROM node:20-alpine\n");
    fs.mkdirSync(path.join(dir, "ignored_dir"));
    fs.writeFileSync(
      path.join(dir, "ignored_dir", "bad.py"),
      "hashlib.md5(b'skip')\n",
    );
    fs.writeFileSync(path.join(dir, ".pqcignore"), "ignored_dir/\n");
    fs.writeFileSync(path.join(dir, "bin.py"), Buffer.from([0, 1, 2]));

    const { findings, assets } = scanCodebase(dir);
    const ids = new Set(findings.map((f) => f.id));
    expect(ids.has("CODE-LEGACY-HASH")).toBe(true);
    expect(ids.has("CODE-BROKEN-CIPHER")).toBe(true);
    expect(ids.has("CODE-WEAK-SYMMETRIC")).toBe(true);
    expect(ids.has("CODE-LEGACY-TLS")).toBe(true);
    expect(ids.has("CODE-RSA-USAGE")).toBe(true);
    expect(ids.has("CODE-CLASSICAL-ECDH")).toBe(true);
    expect(ids.has("CODE-CLASSICAL-SIGNATURE")).toBe(true);
    expect(ids.has("INFRA-TLS-CURVES-CLASSICAL")).toBe(true);
    expect(ids.has("CODE-PQC-READY")).toBe(true);
    expect(ids.has("DEP-NODE-ENGINE")).toBe(true);
    expect(ids.has("DEP-JS-LEGACY-CRYPTO")).toBe(true);
    expect(ids.has("DEP-PYTHON-CRYPTOGRAPHY")).toBe(true);
    expect(ids.has("DEP-GO-VERSION")).toBe(true);
    expect(ids.has("INFRA-DOCKER-PRE-PQC-BASE")).toBe(true);
    expect(
      findings.every((f) => !(f.location ?? "").includes("ignored_dir")),
    ).toBe(true);
    expect(assets.length).toBeGreaterThanOrEqual(10);

    // Single file scan & missing path error
    const single = scanCodebase(path.join(dir, "modern.ts"));
    expect(single.findings.some((f) => f.id === "CODE-PQC-READY")).toBe(true);
    expect(() => scanCodebase(path.join(dir, "missing"))).toThrow(
      /does not exist/,
    );
  });

  it("skips hidden dirs, pyvenv.cfg virtualenvs, unreadable dirs, and enforces broad/file-limit guards", () => {
    const dir = makeTempDir("pqc-targeted-");
    fs.mkdirSync(path.join(dir, ".cache"));
    fs.writeFileSync(
      path.join(dir, ".cache", "bad.py"),
      "hashlib.md5(b'skip')\n",
    );
    fs.mkdirSync(path.join(dir, ".github", "workflows"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, ".github", "workflows", "ci.yml"),
      "cipher: aes-256-gcm\n",
    );

    const venvDir = path.join(dir, "customEnv");
    fs.mkdirSync(path.join(venvDir, "lib"), { recursive: true });
    fs.writeFileSync(path.join(venvDir, "pyvenv.cfg"), "home = /usr/bin\n");
    fs.writeFileSync(
      path.join(venvDir, "lib", "bad.py"),
      "hashlib.md5(b'venv')\n",
    );

    fs.writeFileSync(path.join(dir, "a.py"), "hashlib.md5(b'a')\n");
    fs.writeFileSync(path.join(dir, "b.py"), "hashlib.md5(b'b')\n");
    fs.writeFileSync(path.join(dir, "c.py"), "hashlib.md5(b'c')\n");

    const lockedDir = path.join(dir, "locked");
    fs.mkdirSync(lockedDir);
    fs.writeFileSync(path.join(lockedDir, "secret.py"), "hashlib.md5(b'x')\n");
    const canChmod =
      process.platform !== "win32" &&
      typeof process.geteuid === "function" &&
      process.geteuid() !== 0;
    if (canChmod) {
      fs.chmodSync(lockedDir, 0o000);
    }

    try {
      const { findings } = scanCodebase(dir);
      expect(
        findings.every((f) => !(f.location ?? "").includes(".cache")),
      ).toBe(true);
      expect(
        findings.every((f) => !(f.location ?? "").includes("customEnv")),
      ).toBe(true);
      expect(
        findings.some((f) =>
          (f.location ?? "").includes(".github/workflows/ci.yml"),
        ),
      ).toBe(true);
      if (canChmod) {
        expect(findings.some((f) => f.id === "SCAN-SKIPPED-UNREADABLE")).toBe(
          true,
        );
      }

      const limited = scanCodebase(dir, "hybrid", { maxFiles: 2 });
      expect(
        limited.findings.some((f) => f.id === "SCAN-FILE-LIMIT-REACHED"),
      ).toBe(true);
    } finally {
      if (canChmod) {
        fs.chmodSync(lockedDir, 0o700);
      }
    }

    const home = os.homedir();
    expect(isBroadSystemPath(home)).toBe(true);
    expect(isBroadSystemPath(path.parse(dir).root)).toBe(true);
    expect(isBroadSystemPath(dir)).toBe(false);
    expect(() => scanCodebase(home)).toThrow(/Refusing to recursively scan/);
  });
});
