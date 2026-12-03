export { runAudit } from "./audit.js";
export type { RunAuditOptions } from "./audit.js";

export {
  DEFAULT_MAX_SCAN_FILES,
  isBroadSystemPath,
  scanCodebase,
} from "./auditors/codebase.js";
export type { ScanCodebaseOptions } from "./auditors/codebase.js";
export {
  auditSsh,
  evaluateSshHostProbe,
  parseSshKexInitPayload,
  probeSshHost,
} from "./auditors/ssh.js";
export type { SshHostProber, SshHostProbeResult } from "./auditors/ssh.js";
export {
  auditSystem,
  defaultCommandRunner,
  probeNodeNativePqc,
} from "./auditors/system.js";
export type { CommandResult, CommandRunner } from "./auditors/system.js";
export {
  auditTlsEndpoints,
  evaluateTlsProbe,
  parseHostTarget,
  parseOpenSslSClientOutput,
  probeTlsNode,
  probeTlsOpenSsl,
} from "./auditors/tls.js";
export type { TlsProber, TlsProbeResult } from "./auditors/tls.js";

export {
  PROFILES,
  SEVERITIES,
  VERSION,
  buildAuditReport,
  computeReadinessScore,
  createFinding,
  evaluateExitCode,
  hasFailures,
  redactMetadata,
  redactSensitiveText,
  severityMeetsThreshold,
} from "./models.js";
export type {
  AuditReport,
  AuditSummary,
  CheckStatus,
  CryptoAsset,
  Finding,
  FindingInput,
  Profile,
  Severity,
  Urgency,
} from "./models.js";

export {
  CNSA2_MILESTONES,
  CNSA2_POLICY,
  HYBRID_POLICY,
  assessAlgorithm,
  getPolicy,
  parseSemver,
  versionAtLeast,
} from "./policy.js";
export type { AlgorithmAssessment, PolicySpec, SemverTuple } from "./policy.js";

export {
  REPORT_FORMATS,
  renderCycloneDx,
  renderJson,
  renderMarkdown,
  renderReport,
  renderSarif,
  renderTerminal,
} from "./reporters.js";
export type { ReportFormat } from "./reporters.js";

export {
  HARDENED_SSH_CONFIG_BLOCK,
  HARDENED_SSHD_DROPIN,
  applySshKeygenPlan,
  buildSshKeygenPlan,
  detectHybridKeySupport,
  renderSshKeygenPlan,
} from "./ssh-keygen.js";
export type { SshKeygenMode, SshKeygenPlan } from "./ssh-keygen.js";
