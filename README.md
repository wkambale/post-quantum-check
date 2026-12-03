# Post-Quantum Check (`pqc-check`)

Post-Quantum Check (`pqc-check`) is a read-only post-quantum cryptography readiness auditor, Cryptographic Bill of Materials (CBOM) generator, and hybrid migration toolkit for developers and platform teams.

It helps teams migrate smoothly to NIST FIPS 203 (**ML-KEM**), NIST FIPS 204 (**ML-DSA**), and FIPS 197 (**AES-256-GCM**) while maintaining hybrid **X25519 + ML-KEM** (`X25519MLKEM768` for TLS 1.3 and `mlkem768x25519-sha256` for OpenSSH) for zero-breakage transition, with an optional strict **NSA CNSA 2.0** profile (`--profile cnsa2`).

## Design principles

- **Audit first, remediate explicitly**: Core audit commands are strictly read-only and never mutate production configs or overwrite keys.
- **Zero runtime dependencies**: Both the Python CLI (`pqc-check`) and the Node.js CLI (`packages/js`) ship with zero required third-party runtime dependencies.
- **Hybrid by default**: Prioritizes immediate harvest-now, decrypt-later (HNDL) protection using `X25519MLKEM768` and `mlkem768x25519-sha256` alongside `AES-256-GCM` and `ML-DSA`.
- **No secret leakage**: Private keys, passphrases, and secret metadata are redacted before any report, log, or exception is emitted.

## Quick start

```bash
pip install -e .
pqc-check policy --profile hybrid
pqc-check policy --profile cnsa2 --format json
```

## License

MIT. See [LICENSE](LICENSE).
