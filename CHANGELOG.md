# Changelog

All notable changes to Post-Quantum Check (`post-quantum-check`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-03

### Added

- Live step-by-step progress output on `stderr` across all CLI commands (suppressed with `-q` / `--quiet` and never written to `stdout` so JSON, SARIF, and CycloneDX piping stays clean).
- `--verbose` flag for expanding grouped terminal findings into exhaustive per-file details.
- Targeted scanning safety guards: `--allow-broad-scan` and `--max-files` (default `5000`) flags for `scan` and `audit`, plus `is_broad_system_path` / `isBroadSystemPath` helpers.

### Changed

- Redesigned terminal output into numbered category sections (`System and runtimes`, `Live TLS endpoints`, `SSH keys and configuration`, `Dependencies and containers`, `Codebase findings`), grouping repeated codebase and dependency findings by rule with sample locations, a single remediation per rule, and a deduplicated `Priority next steps (HNDL first)` summary.
- Deduplicated repeated codebase and dependency rule penalties in `readiness_score()` so a single recurring rule does not immediately drop scores to `0/100`.

### Fixed

- Prevented `EACCES` / `PermissionError` crashes when traversing unreadable directories in both Node.js and Python scanners (no `sudo` required; unreadable paths are skipped and summarized under `SCAN-SKIPPED-UNREADABLE`).
- Prevented accidental full-machine scans from home (`~`) or OS root directories (`audit` skips the broad codebase scan gracefully with `SCAN-SKIPPED-BROAD-PATH` while still running system, SSH, and TLS checks; `scan` refuses with exit code `2` unless `--allow-broad-scan` is supplied).
- Automatically skipped hidden directories (except `.github`), Python virtual environments containing `pyvenv.cfg`, `site-packages`, `dist-packages`, `vendor`, `Pods`, `Library`, and `Applications`.

## [0.1.0] - 2026-12-03

### Added

- Core models (`Finding`, `CryptoAsset`, `AuditReport`), secret redaction utilities, and policy engine supporting `hybrid` (default) and strict `cnsa2` profiles.
- Local system and runtime auditor (`post-quantum-check system`) covering OpenSSL 3.5+, OpenSSH 10.0+, Python `ssl` and `cryptography`, Node.js 24.7+/26, and Go 1.24+.
- Live TLS endpoint auditor (`post-quantum-check tls`) checking TLS 1.3, hybrid `X25519MLKEM768` / `SecP384r1MLKEM1024`, and `TLS_AES_256_GCM_SHA384` via OpenSSL 3.5+ with stdlib fallback.
- SSH key, config, and RFC 4253 remote KEXINIT auditor (`post-quantum-check ssh`), dry-run-first cross-OS SSH keygen helper (`post-quantum-check ssh-keygen`), and standalone macOS, Linux, and Windows PowerShell scripts under `scripts/`.
- Static codebase, reverse-proxy config, and dependency manifest CBOM scanner (`post-quantum-check scan`) covering `pyproject.toml`, `requirements*.txt`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, and `Dockerfile` with `.pqcignore` and inline suppression support.
- Five deterministic report renderers: Terminal (ANSI and `--no-color`), JSON, Markdown, CycloneDX 1.6 CBOM JSON, and SARIF 2.1.0 for GitHub Code Scanning.
- Combined `post-quantum-check audit` command, non-root multi-stage `Dockerfile`, and reusable composite GitHub Action (`action.yml`).
- Zero-dependency Node.js and TypeScript CLI package (`packages/js/`) with full command and reporter parity tested across Node 22, 24, and 26.
- MkDocs Material documentation site with migration playbooks and permanent architecture invariant tests.
