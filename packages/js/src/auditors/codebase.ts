import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import type {
  CheckStatus,
  CryptoAsset,
  Finding,
  Profile,
  Severity,
  Urgency,
} from "../models.js";
import { createFinding } from "../models.js";
import { getPolicy, parseSemver, versionAtLeast } from "../policy.js";

const MAX_SCAN_FILE_BYTES = 512 * 1024;
export const DEFAULT_MAX_SCAN_FILES = 5000;
const IGNORE_MARKER = "post-quantum-check: ignore";
const ALLOWED_HIDDEN_DIRS = new Set([".github"]);
const BROAD_POSIX_PATHS = new Set([
  "/users",
  "/home",
  "/system",
  "/usr",
  "/var",
  "/private/var",
  "/etc",
  "/private/etc",
  "/opt",
  "/applications",
  "/library",
]);
const BROAD_WIN_PATHS = new Set([
  "c:/windows",
  "c:/users",
  "c:/program files",
  "c:/program files (x86)",
]);

const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  ".venv",
  "venv",
  "env",
  "node_modules",
  "dist",
  "build",
  "site",
  "target",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  ".ruff_cache",
  "coverage",
  "htmlcov",
  "site-packages",
  "dist-packages",
  "vendor",
  "third_party",
  "Pods",
  "Library",
  "Applications",
  "DerivedData",
  "out",
  "obj",
  "bower_components",
  "Carthage",
]);

const CODE_EXTENSIONS = new Set([
  ".py",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".go",
  ".java",
  ".kt",
  ".rs",
  ".c",
  ".h",
  ".cpp",
  ".hpp",
  ".cs",
  ".rb",
  ".php",
  ".conf",
  ".cfg",
  ".cnf",
  ".ini",
  ".yaml",
  ".yml",
  ".tf",
  ".hcl",
  ".toml",
]);

const CONFIG_FILENAMES = new Set([
  "Dockerfile",
  "Caddyfile",
  "nginx.conf",
  "haproxy.cfg",
  "openssl.cnf",
]);

interface PatternRule {
  ruleId: string;
  title: string;
  algorithm: string;
  primitive: string;
  severity: Severity;
  status: CheckStatus;
  urgency: Urgency;
  quantumSafe: boolean;
  hybrid: boolean;
  pattern: RegExp;
  message: string;
  remediation: string;
  recommendedReplacement: string | null;
}

const PATTERN_RULES: readonly PatternRule[] = [
  {
    ruleId: "CODE-LEGACY-HASH",
    title: "Weak legacy hash algorithm (MD5 or SHA-1)",
    algorithm: "MD5/SHA-1",
    primitive: "hash",
    severity: "critical",
    status: "fail",
    urgency: "hndl_immediate",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:hashlib\.(?:md5|sha1)\b|createHash\(\s*["'](?:md5|sha1|sha-1)["']|crypto\/(?:md5|sha1)\b|MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-1|SHA1)["'])/i,
    message: "Detected weak hash algorithm (MD5 or SHA-1).",
    remediation: "Replace with SHA-256 (hybrid) or SHA-384/SHA-512 (CNSA 2.0).",
    recommendedReplacement: "SHA-384 / SHA-512",
  },
  {
    ruleId: "CODE-BROKEN-CIPHER",
    title: "Broken symmetric cipher or ECB mode detected",
    algorithm: "DES/3DES/RC4/ECB",
    primitive: "symmetric",
    severity: "critical",
    status: "fail",
    urgency: "hndl_immediate",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:\b(?:TripleDES|3DES|RC4|ARC4|DES-EDE3|des-ede3|rc4|aes-128-ecb|aes-256-ecb)\b|modes\.ECB\b|AES\/ECB\/)/i,
    message:
      "Detected cryptographically broken cipher or unauthenticated ECB mode.",
    remediation: "Migrate immediately to authenticated AES-256-GCM.",
    recommendedReplacement: "AES-256-GCM",
  },
  {
    ruleId: "CODE-WEAK-SYMMETRIC",
    title: "128-bit AES or non-AEAD CBC symmetric cipher detected",
    algorithm: "AES-128/CBC",
    primitive: "symmetric",
    severity: "medium",
    status: "warn",
    urgency: "hygiene",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:\b(?:aes-128-gcm|aes-128-cbc|aes-256-cbc|aes-192-cbc|AES_128_GCM)\b|modes\.CBC\b|AES\/CBC\/)/i,
    message: "Detected AES-128 or unauthenticated CBC cipher mode.",
    remediation:
      "Upgrade symmetric encryption to AES-256-GCM with random 96-bit nonces and AAD.",
    recommendedReplacement: "AES-256-GCM",
  },
  {
    ruleId: "CODE-LEGACY-TLS",
    title: "Deprecated TLS 1.0 or TLS 1.1 configuration detected",
    algorithm: "TLSv1.0/1.1",
    primitive: "tls",
    severity: "critical",
    status: "fail",
    urgency: "hndl_immediate",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:\bTLSv1(?:_0|_1|\.0|\.1)\b|ssl_protocols[^;\n]*\bTLSv1(?:\.1)?\b(?!\.2|\.3)|PROTOCOL_TLSv1(?:_1)?\b)/,
    message: "Detected legacy TLS 1.0 or TLS 1.1 protocol reference.",
    remediation:
      "Enforce TLS 1.2 minimum (prefer TLS 1.3) and enable hybrid X25519MLKEM768.",
    recommendedReplacement: "TLSv1.3 + X25519MLKEM768",
  },
  {
    ruleId: "CODE-RSA-USAGE",
    title: "Quantum-vulnerable RSA key generation or encryption detected",
    algorithm: "RSA",
    primitive: "asymmetric-kem/sig",
    severity: "high",
    status: "fail",
    urgency: "hndl_immediate",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:rsa\.generate_private_key\b|generateKeyPairSync\(\s*["']rsa["']|rsa\.GenerateKey\b|KeyPairGenerator\.getInstance\(\s*["']RSA["']|RSA_PKCS1_PADDING\b|padding\.PKCS1v15\b)/,
    message:
      "Detected RSA cryptographic primitive vulnerable to Shor's algorithm.",
    remediation:
      "Migrate key encapsulation/encryption to ML-KEM-768/1024 + AES-256-GCM and digital signatures to ML-DSA-65/87.",
    recommendedReplacement: "ML-KEM-768/1024 + ML-DSA-65/87",
  },
  {
    ruleId: "CODE-CLASSICAL-ECDH",
    title: "Classical-only ECDH/X25519 key agreement detected",
    algorithm: "ECDH/X25519",
    primitive: "kem",
    severity: "high",
    status: "warn",
    urgency: "hndl_immediate",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:\bec\.ECDH\b|X25519PrivateKey\.generate\b|crypto\.createECDH\b|ecdh\.X25519\b)/,
    message:
      "Detected classical elliptic-curve key agreement without hybrid ML-KEM.",
    remediation:
      "Combine X25519 with ML-KEM-768 (X25519MLKEM768) or ML-KEM-1024 to eliminate HNDL exposure.",
    recommendedReplacement: "X25519MLKEM768 / ML-KEM-1024",
  },
  {
    ruleId: "CODE-CLASSICAL-SIGNATURE",
    title: "Classical-only ECDSA or Ed25519 signing detected",
    algorithm: "ECDSA/Ed25519",
    primitive: "signature",
    severity: "medium",
    status: "warn",
    urgency: "transition_soon",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:\bec\.ECDSA\b|Ed25519PrivateKey\.generate\b|ecdsa\.Sign\b|ed25519\.Sign\b)/,
    message:
      "Detected classical digital signature algorithm (ECDSA or Ed25519).",
    remediation:
      "Plan migration to NIST FIPS 204 ML-DSA-65 (hybrid profile) or ML-DSA-87 (CNSA 2.0).",
    recommendedReplacement: "ML-DSA-65 / ML-DSA-87",
  },
  {
    ruleId: "INFRA-TLS-CURVES-CLASSICAL",
    title: "Proxy TLS curve list omits hybrid post-quantum X25519MLKEM768",
    algorithm: "TLS-curves",
    primitive: "tls-kex",
    severity: "high",
    status: "fail",
    urgency: "hndl_immediate",
    quantumSafe: false,
    hybrid: false,
    pattern:
      /(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+Curves|ecdh_curves)\s+(?![^\n;]*(?:MLKEM|mlkem))[^\n;]+/,
    message:
      "Explicit TLS curve configuration omits X25519MLKEM768 / SecP384r1MLKEM1024.",
    remediation:
      "Prepend `X25519MLKEM768` (or `SecP384r1MLKEM1024` for CNSA 2.0) to the proxy TLS group list.",
    recommendedReplacement: "X25519MLKEM768:X25519:prime256v1",
  },
  {
    ruleId: "CODE-PQC-READY",
    title: "Post-quantum or AES-256-GCM primitive detected",
    algorithm: "ML-KEM/ML-DSA/AES-256-GCM",
    primitive: "pqc",
    severity: "info",
    status: "pass",
    urgency: "compliant",
    quantumSafe: true,
    hybrid: true,
    pattern:
      /(?:\bX25519MLKEM768\b|\bSecP384r1MLKEM1024\b|\bML-KEM-(?:768|1024)\b|\bMLKEM(?:768|1024)\b|\bML-DSA-(?:65|87)\b|\bMLDSA(?:65|87)\b|\bml-kem-(?:768|1024)\b|\bml-dsa-(?:65|87)\b|\bmlkem768x25519-sha256\b|\bAESGCM\b|\baes-256-gcm\b)/,
    message:
      "Detected NIST PQC (ML-KEM/ML-DSA/X25519MLKEM768) or AES-256-GCM usage.",
    remediation: "None required.",
    recommendedReplacement: null,
  },
];

const PY_CRYPTO_DEP_RE =
  /cryptography\s*(?:>=|==|~=|<=)?\s*(\d+\.\d+(?:\.\d+)?)/i;
const GO_MOD_VER_RE = /^go\s+(\d+\.\d+(?:\.\d+)?)\s*$/m;
const DOCKER_FROM_RE = /^FROM\s+([^\s]+)/gim;

function loadIgnorePatterns(rootDir: string): string[] {
  const ignoreFile = path.join(rootDir, ".pqcignore");
  if (!fs.existsSync(ignoreFile)) {
    return [];
  }
  try {
    return fs
      .readFileSync(ignoreFile, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
  } catch {
    return [];
  }
}

function isIgnored(relPosix: string, patterns: readonly string[]): boolean {
  for (const raw of patterns) {
    const cleaned = raw.replace(/\/+$/, "");
    if (
      relPosix === cleaned ||
      relPosix.startsWith(`${cleaned}/`) ||
      (cleaned.includes("*") &&
        new RegExp(
          `^${cleaned.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`,
        ).test(relPosix))
    ) {
      return true;
    }
  }
  return false;
}

function auditPackageJson(
  filePath: string,
  rel: string,
  profile: Profile,
  findings: Finding[],
  assets: CryptoAsset[],
): void {
  const policy = getPolicy(profile);
  let data: Record<string, unknown>;
  try {
    data = JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<
      string,
      unknown
    >;
  } catch {
    return;
  }

  const engines = data.engines as Record<string, unknown> | undefined;
  if (engines && typeof engines.node === "string") {
    const nodeVer = parseSemver(engines.node);
    if (
      (nodeVer[0] !== 0 || nodeVer[1] !== 0 || nodeVer[2] !== 0) &&
      !versionAtLeast(nodeVer, policy.min_node_pqc)
    ) {
      findings.push(
        createFinding({
          id: "DEP-NODE-ENGINE",
          title: "package.json Node.js engine floor predates native PQC",
          category: "dependency",
          severity: "low",
          status: "warn",
          urgency: "transition_soon",
          target: rel,
          location: rel,
          algorithm: `node ${engines.node}`,
          message: `${rel} specifies engines.node \`${engines.node}\`; native ML-KEM/ML-DSA require Node 24.7+.`,
          remediation:
            "Ensure production containers run Node.js 24.7+ (or 26) and gate PQC features with runtime checks.",
        }),
      );
    }
  }

  for (const section of ["dependencies", "devDependencies"] as const) {
    const deps = data[section] as Record<string, unknown> | undefined;
    if (!deps || typeof deps !== "object") continue;
    for (const legacyPkg of ["node-forge", "crypto-js", "jsencrypt"]) {
      if (legacyPkg in deps) {
        assets.push({
          name: `${legacyPkg}@${String(deps[legacyPkg])}`,
          asset_type: "library",
          primitive: "js-crypto",
          location: rel,
          quantum_safe: false,
          hybrid: false,
          recommended_replacement: "Node.js built-in node:crypto (Node 24.7+)",
        });
        findings.push(
          createFinding({
            id: "DEP-JS-LEGACY-CRYPTO",
            title: `Legacy JavaScript crypto package \`${legacyPkg}\` detected`,
            category: "dependency",
            severity: "medium",
            status: "warn",
            urgency: "transition_soon",
            target: rel,
            location: rel,
            algorithm: legacyPkg,
            message: `${rel} depends on \`${legacyPkg}\`, which lacks FIPS 203/204 PQC algorithms.`,
            remediation:
              "Migrate to Node.js native `node:crypto` (AES-256-GCM, ML-KEM, ML-DSA on Node 24.7+).",
          }),
        );
      }
    }
  }
}

function auditPythonManifest(
  filePath: string,
  rel: string,
  profile: Profile,
  findings: Finding[],
  assets: CryptoAsset[],
): void {
  const policy = getPolicy(profile);
  let text: string;
  try {
    text = fs.readFileSync(filePath, "utf8");
  } catch {
    return;
  }
  const match = text.match(PY_CRYPTO_DEP_RE);
  if (!match?.[1]) return;
  const ver = parseSemver(match[1]);
  const ok = versionAtLeast(ver, policy.min_python_cryptography);
  assets.push({
    name: match[0].trim(),
    asset_type: "library",
    primitive: "python-crypto",
    location: rel,
    quantum_safe: ok,
    hybrid: false,
    recommended_replacement: ok ? null : "cryptography>=50.0.2",
  });
  findings.push(
    createFinding({
      id: "DEP-PYTHON-CRYPTOGRAPHY",
      title: ok
        ? "Python cryptography dependency supports native ML-KEM and ML-DSA"
        : "Python cryptography dependency predates native ML-KEM/ML-DSA",
      category: "dependency",
      severity: ok ? "info" : "medium",
      status: ok ? "pass" : "warn",
      urgency: ok ? "compliant" : "transition_soon",
      target: rel,
      location: rel,
      algorithm: match[0].trim(),
      message: `Found \`${match[0].trim()}\` in ${rel}.`,
      remediation: ok
        ? "None required."
        : "Upgrade to `cryptography>=50.0.2` for native FIPS 203 ML-KEM and FIPS 204 ML-DSA.",
    }),
  );
}

function auditGoMod(
  filePath: string,
  rel: string,
  profile: Profile,
  findings: Finding[],
  assets: CryptoAsset[],
): void {
  const policy = getPolicy(profile);
  let text: string;
  try {
    text = fs.readFileSync(filePath, "utf8");
  } catch {
    return;
  }
  const match = text.match(GO_MOD_VER_RE);
  if (!match?.[1]) return;
  const ver = parseSemver(match[1]);
  const ok = versionAtLeast(ver, policy.min_go_pqc);
  assets.push({
    name: `go ${match[1]}`,
    asset_type: "library",
    primitive: "go-tls/kem",
    location: rel,
    quantum_safe: ok,
    hybrid: ok,
    recommended_replacement: ok ? null : "go 1.24+",
  });
  findings.push(
    createFinding({
      id: "DEP-GO-VERSION",
      title: ok
        ? "go.mod targets Go 1.24+ with default X25519MLKEM768 TLS"
        : "go.mod targets Go < 1.24 without built-in X25519MLKEM768",
      category: "dependency",
      severity: ok ? "info" : "medium",
      status: ok ? "pass" : "warn",
      urgency: ok ? "compliant" : "hndl_immediate",
      target: rel,
      location: rel,
      algorithm: `go ${match[1]}`,
      message: `${rel} declares \`go ${match[1]}\`.`,
      remediation: ok
        ? "None required."
        : "Upgrade go.mod toolchain to Go 1.24+ for built-in `crypto/mlkem` and default X25519MLKEM768 TLS.",
    }),
  );
}

function auditDockerfile(
  filePath: string,
  rel: string,
  findings: Finding[],
): void {
  let text: string;
  try {
    text = fs.readFileSync(filePath, "utf8");
  } catch {
    return;
  }
  const legacyImages = [
    "node:18",
    "node:20",
    "node:22",
    "golang:1.21",
    "golang:1.22",
    "golang:1.23",
    "ubuntu:20.04",
    "ubuntu:22.04",
    "debian:bullseye",
    "alpine:3.18",
    "alpine:3.19",
    "alpine:3.20",
  ];
  for (const match of text.matchAll(DOCKER_FROM_RE)) {
    const img = match[1] ?? "";
    const lower = img.toLowerCase();
    if (legacyImages.some((legacy) => lower.includes(legacy))) {
      findings.push(
        createFinding({
          id: "INFRA-DOCKER-PRE-PQC-BASE",
          title: `Dockerfile base image \`${img}\` predates OpenSSL 3.5+ / PQC runtimes`,
          category: "dependency",
          severity: "medium",
          status: "warn",
          urgency: "transition_soon",
          target: rel,
          location: rel,
          algorithm: img,
          message: `Base image \`${img}\` typically ships pre-PQC OpenSSL/runtime toolchains.`,
          remediation:
            "Upgrade base image to a PQC-capable release (Node 24.7+/26, Go 1.24+, Alpine 3.22+, Ubuntu 25.10+/26.04+).",
        }),
      );
    }
  }
}

function scanTextFile(
  filePath: string,
  rel: string,
  findings: Finding[],
  assets: CryptoAsset[],
): void {
  let raw: Buffer;
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_SCAN_FILE_BYTES) {
      return;
    }
    raw = fs.readFileSync(filePath);
  } catch {
    return;
  }
  if (raw.subarray(0, 4096).includes(0)) {
    return;
  }
  const lines = raw.toString("utf8").split(/\r?\n/);
  const seen = new Set<string>();

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    if (line.includes(IGNORE_MARKER)) {
      continue;
    }
    for (const rule of PATTERN_RULES) {
      if (seen.has(rule.ruleId)) continue;
      if (rule.pattern.test(line)) {
        seen.add(rule.ruleId);
        const loc = `${rel}:${i + 1}`;
        assets.push({
          name: rule.algorithm,
          asset_type: "algorithm",
          primitive: rule.primitive,
          location: loc,
          quantum_safe: rule.quantumSafe,
          hybrid: rule.hybrid,
          recommended_replacement: rule.recommendedReplacement,
        });
        findings.push(
          createFinding({
            id: rule.ruleId,
            title: rule.title,
            category: "codebase",
            severity: rule.severity,
            status: rule.status,
            urgency: rule.urgency,
            target: rel,
            location: loc,
            algorithm: rule.algorithm,
            message: rule.message,
            remediation: rule.remediation,
          }),
        );
      }
    }
  }
}

export interface ScanCodebaseOptions {
  allowBroadScan?: boolean;
  maxFiles?: number;
}

function realpathSafe(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

export function isBroadSystemPath(rootPath: string): boolean {
  const resolved = realpathSafe(rootPath);
  if (path.dirname(resolved) === resolved) {
    return true;
  }
  try {
    const homeDir = realpathSafe(os.homedir());
    if (resolved === homeDir) {
      return true;
    }
  } catch {
    // ignore homedir resolution issues
  }
  const normalized = resolved
    .replace(/\\/g, "/")
    .replace(/\/+$/, "")
    .toLowerCase();
  return BROAD_POSIX_PATHS.has(normalized) || BROAD_WIN_PATHS.has(normalized);
}

function isVenvDir(dirPath: string): boolean {
  try {
    return fs.statSync(path.join(dirPath, "pyvenv.cfg")).isFile();
  } catch {
    return false;
  }
}

function shouldSkipDir(dirPath: string, name: string): boolean {
  if (SKIP_DIRS.has(name)) {
    return true;
  }
  if (name.startsWith(".") && !ALLOWED_HIDDEN_DIRS.has(name)) {
    return true;
  }
  return isVenvDir(dirPath);
}

function isScannableFile(name: string): boolean {
  if (
    name === "pyproject.toml" ||
    name === "package.json" ||
    name === "go.mod" ||
    name === "Cargo.toml" ||
    name === "pom.xml" ||
    name === "Dockerfile" ||
    name.startsWith("Dockerfile.") ||
    (name.startsWith("requirements") && name.endsWith(".txt")) ||
    CONFIG_FILENAMES.has(name)
  ) {
    return true;
  }
  return CODE_EXTENSIONS.has(path.extname(name).toLowerCase());
}

interface WalkState {
  out: Array<{ full: string; rel: string }>;
  maxFiles: number;
  skippedUnreadable: number;
  limitReached: boolean;
}

function walkFiles(
  root: string,
  currentDir: string,
  ignorePatterns: readonly string[],
  state: WalkState,
): void {
  if (state.limitReached) {
    return;
  }
  let entries: fs.Dirent[];
  try {
    entries = fs
      .readdirSync(currentDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    state.skippedUnreadable += 1;
    return;
  }

  for (const entry of entries) {
    if (state.limitReached) {
      return;
    }
    if (entry.isSymbolicLink()) continue;
    const full = path.join(currentDir, entry.name);
    const rel = path.relative(root, full).split(path.sep).join("/");
    if (entry.isDirectory()) {
      if (shouldSkipDir(full, entry.name) || isIgnored(rel, ignorePatterns)) {
        continue;
      }
      walkFiles(root, full, ignorePatterns, state);
    } else if (entry.isFile()) {
      if (!isScannableFile(entry.name) || isIgnored(rel, ignorePatterns)) {
        continue;
      }
      if (state.maxFiles > 0 && state.out.length >= state.maxFiles) {
        state.limitReached = true;
        return;
      }
      state.out.push({ full, rel });
    }
  }
}

export function scanCodebase(
  rootPath: string,
  profile: Profile = "hybrid",
  options: ScanCodebaseOptions = {},
): { findings: Finding[]; assets: CryptoAsset[] } {
  const resolved = path.resolve(rootPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  const allowBroadScan = options.allowBroadScan ?? false;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_SCAN_FILES;

  if (stat.isDirectory() && !allowBroadScan && isBroadSystemPath(resolved)) {
    throw new Error(
      `Refusing to recursively scan broad home or system directory '${resolved}'. Pass a specific project directory (for example, ./my-app), or pass --allow-broad-scan to override.`,
    );
  }

  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];

  const ignorePatterns = loadIgnorePatterns(
    stat.isDirectory() ? resolved : path.dirname(resolved),
  );
  const walkState: WalkState = {
    out: [],
    maxFiles,
    skippedUnreadable: 0,
    limitReached: false,
  };
  if (stat.isFile()) {
    walkState.out.push({ full: resolved, rel: path.basename(resolved) });
  } else {
    walkFiles(resolved, resolved, ignorePatterns, walkState);
  }

  for (const { full, rel } of walkState.out) {
    const name = path.basename(full);
    if (name === "package.json") {
      auditPackageJson(full, rel, profile, findings, assets);
    } else if (
      name === "pyproject.toml" ||
      (name.startsWith("requirements") && name.endsWith(".txt"))
    ) {
      auditPythonManifest(full, rel, profile, findings, assets);
    } else if (name === "go.mod") {
      auditGoMod(full, rel, profile, findings, assets);
    } else if (name === "Dockerfile" || name.startsWith("Dockerfile.")) {
      auditDockerfile(full, rel, findings);
    }

    const ext = path.extname(name).toLowerCase();
    if (CODE_EXTENSIONS.has(ext) || CONFIG_FILENAMES.has(name)) {
      scanTextFile(full, rel, findings, assets);
    }
  }

  const targetLabel = path.basename(resolved) || resolved;
  if (walkState.skippedUnreadable > 0) {
    findings.push(
      createFinding({
        id: "SCAN-SKIPPED-UNREADABLE",
        title: "Skipped unreadable paths due to filesystem permissions",
        category: "codebase",
        severity: "info",
        status: "skip",
        urgency: "hygiene",
        target: targetLabel,
        message: `Skipped ${walkState.skippedUnreadable} unreadable path(s) under '${resolved}' without requiring elevated privileges.`,
        remediation:
          "No action required; do not run post-quantum-check with sudo.",
      }),
    );
  }
  if (walkState.limitReached) {
    findings.push(
      createFinding({
        id: "SCAN-FILE-LIMIT-REACHED",
        title: "Codebase scan reached maximum file limit",
        category: "codebase",
        severity: "info",
        status: "skip",
        urgency: "hygiene",
        target: targetLabel,
        message: `Stopped after scanning ${maxFiles} source and manifest files under '${resolved}'.`,
        remediation:
          "Target a narrower project directory, exclude generated folders in .pqcignore, or raise --max-files.",
      }),
    );
  }

  return { findings, assets };
}
