# Codebase and CBOM scanning

`post-quantum-check scan [path]` statically discovers cryptographic algorithms, reverse-proxy TLS settings, and crypto library versions without executing repository code, producing both prioritized findings and a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).

## Running a codebase scan

```bash
# Terminal summary
post-quantum-check scan .

# Export CycloneDX 1.6 CBOM JSON
post-quantum-check scan . --format cyclonedx --output cbom.json

# Export SARIF 2.1.0 for GitHub Code Scanning
post-quantum-check scan . --format sarif --output pqc-report.sarif --fail-on high
```

## What `post-quantum-check scan` detects

### Source code and reverse-proxy patterns

| Finding ID | Severity | Urgency | Pattern scope |
| --- | --- | --- | --- |
| `CODE-LEGACY-HASH` | Critical | `hndl_immediate` | MD5 and SHA-1 across Python, JS/TS, Go, Java |
| `CODE-BROKEN-CIPHER` | Critical | `hndl_immediate` | DES, 3DES, RC4, and unauthenticated ECB mode |
| `CODE-LEGACY-TLS` | Critical | `hndl_immediate` | TLS 1.0 and TLS 1.1 references and configs |
| `CODE-RSA-USAGE` | High | `hndl_immediate` | RSA key generation and PKCS#1 v1.5 encryption |
| `INFRA-TLS-CURVES-CLASSICAL` | High | `hndl_immediate` | Nginx, Apache, or Envoy curve lists omitting `MLKEM` |
| `CODE-CLASSICAL-ECDH` | High | `hndl_immediate` | Classical-only ECDH / X25519 key agreement |
| `CODE-CLASSICAL-SIGNATURE` | Medium | `transition_soon` | Classical-only ECDSA and Ed25519 signing |
| `CODE-WEAK-SYMMETRIC` | Medium | `hygiene` | AES-128 and non-AEAD CBC cipher modes |
| `CODE-PQC-READY` | Info (Pass) | `compliant` | `X25519MLKEM768`, `SecP384r1MLKEM1024`, ML-KEM, ML-DSA, `AES-256-GCM` |

### Dependency manifests and Dockerfiles

- `pyproject.toml` and `requirements*.txt`: checks `cryptography>=50.0.2` and flags legacy `pycrypto` / `pycryptodome`.
- `package.json`: checks `engines.node` against Node 24.7+ and flags legacy `node-forge`, `crypto-js`, and `jsencrypt`.
- `go.mod`: checks Go 1.24+ for built-in `crypto/mlkem` and default `X25519MLKEM768`.
- `Cargo.toml`: checks `rustls>=0.23.20` and detects `ml-kem`, `ml-dsa`, and `aws-lc-rs`.
- `pom.xml`: checks Bouncy Castle `bcprov-jdk18on` / `bcpkix-jdk18on` 1.79+.
- `Dockerfile` and `Dockerfile.*`: flags pre-PQC base images (`node:18/20/22`, `golang:1.21/22/23`, `ubuntu:20.04/22.04`, `debian:bullseye`, `alpine:3.18/19/20`).

## Ignoring intentional paths or lines

Create a `.pqcignore` file at the repository root to skip test fixtures, generated files, or legacy compatibility adapters:

```gitignore
# .pqcignore
tests/fixtures/
legacy_compat/
*.generated.ts
```

To suppress a single unavoidable line (for example, an external gateway protocol that mandates RSA or SHA-1), append an inline comment:

```python
import hashlib

legacy_checksum = hashlib.sha1(b"non-cryptographic-etag").hexdigest()  # post-quantum-check: ignore
```

## Safety boundaries

- Symlinks are never followed (`followlinks=False`).
- Binary files (NUL byte in the first 4 KiB) are skipped automatically.
- Files larger than 512 KiB are skipped to guarantee bounded memory and fast CI execution.
- Standard build and vendor directories (`.git`, `node_modules`, `.venv`, `dist`, `build`, `target`) are skipped automatically.
