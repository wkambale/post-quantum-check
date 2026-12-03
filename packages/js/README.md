# post-quantum-check (Node.js and TypeScript CLI)

Zero-dependency Node.js/TypeScript CLI and programmatic library for auditing systems, TLS endpoints, SSH configurations, and source repositories for NIST post-quantum cryptography readiness (ML-KEM, ML-DSA, AES-256-GCM, and hybrid `X25519MLKEM768`).

## Requirements

- Node.js 22+ (Node.js 24.7+ or 26 recommended for native `node:crypto` ML-KEM and ML-DSA)
- Zero runtime npm dependencies

## Quick usage

```bash
npx post-quantum-check policy
npx post-quantum-check system
npx post-quantum-check tls api.example.com
npx post-quantum-check ssh
npx post-quantum-check ssh-keygen
npx post-quantum-check scan . --format cyclonedx --output cbom.json
npx post-quantum-check audit . --hosts api.example.com --format terminal
npx post-quantum-check audit . --format sarif --output pqc-report.sarif --fail-on high
```

Pass `--verbose` for exhaustive per-file terminal details, `--quiet` to suppress live `stderr` progress, or `--allow-broad-scan` / `--max-files <n>` to adjust targeted scan boundaries.
