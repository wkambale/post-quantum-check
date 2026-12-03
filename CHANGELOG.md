# Changelog

All notable changes to Post-Quantum Check (`pqc-check`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-03

### Added

- Core models (`Finding`, `CryptoAsset`, `AuditReport`), secret redaction utilities, and policy engine supporting `hybrid` (default) and strict `cnsa2` profiles.
- Local system and runtime auditor (`pqc-check system`) covering OpenSSL 3.5+, OpenSSH 10.0+, Python `ssl` and `cryptography`, Node.js 24.7+/26, and Go 1.24+.
- Live TLS endpoint auditor (`pqc-check tls`) checking TLS 1.3, hybrid `X25519MLKEM768` / `SecP384r1MLKEM1024`, and `TLS_AES_256_GCM_SHA384` via OpenSSL 3.5+ with stdlib fallback.
- SSH key, config, and RFC 4253 remote KEXINIT auditor (`pqc-check ssh`), dry-run-first cross-OS SSH keygen helper (`pqc-check ssh-keygen`), and standalone macOS, Linux, and Windows PowerShell scripts under `scripts/`.
- Static codebase, reverse-proxy config, and dependency manifest CBOM scanner (`pqc-check scan`) covering `pyproject.toml`, `requirements*.txt`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, and `Dockerfile` with `.pqcignore` and inline suppression support.
- Five deterministic report renderers: Terminal (ANSI and `--no-color`), JSON, Markdown, CycloneDX 1.6 CBOM JSON, and SARIF 2.1.0 for GitHub Code Scanning.
- Combined `pqc-check audit` command, non-root multi-stage `Dockerfile`, and reusable composite GitHub Action (`action.yml`).
- Zero-dependency Node.js and TypeScript CLI package (`packages/js/`) with full command and reporter parity tested across Node 22, 24, and 26.
- MkDocs Material documentation site with migration playbooks and permanent architecture invariant tests.
