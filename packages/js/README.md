# pqc-check (Node.js and TypeScript CLI)

Zero-dependency Node.js/TypeScript CLI and programmatic library for auditing systems, TLS endpoints, SSH configurations, and source repositories for NIST post-quantum cryptography readiness (ML-KEM, ML-DSA, AES-256-GCM, and hybrid `X25519MLKEM768`).

## Requirements

- Node.js 22+ (Node.js 24.7+ or 26 recommended for native `node:crypto` ML-KEM and ML-DSA)
- Zero runtime npm dependencies

## Quick usage

```bash
npx pqc-check policy
npx pqc-check system
npx pqc-check tls api.example.com
npx pqc-check ssh
npx pqc-check ssh-keygen
npx pqc-check scan . --format cyclonedx --output cbom.json
npx pqc-check audit . --format sarif --output pqc-report.sarif --fail-on high
```
