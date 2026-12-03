# Post-Quantum Check (`post-quantum-check`)

Post-Quantum Check helps developers, security engineers, and platform teams audit and migrate production systems to NIST post-quantum cryptography:

- **FIPS 203 (ML-KEM)** for key encapsulation, prioritizing hybrid **X25519 + ML-KEM** (`X25519MLKEM768` in TLS 1.3 and `mlkem768x25519-sha256` in OpenSSH) for zero-breakage transition.
- **FIPS 204 (ML-DSA)** for post-quantum digital signatures (`ML-DSA-65` in hybrid transition, `ML-DSA-87` for strict CNSA 2.0).
- **FIPS 197 (AES-256-GCM)** for 256-bit authenticated symmetric encryption resilient to Grover's algorithm.

## Migration profiles

| Profile | Key exchange | Digital signatures | Symmetric encryption | Primary use case |
| --- | --- | --- | --- | --- |
| `hybrid` (default) | `X25519MLKEM768`, `mlkem768x25519-sha256` | `ML-DSA-65`, `ML-DSA-87` | `AES-256-GCM` | Broad internet, enterprise, and zero-breakage rollout |
| `cnsa2` | `SecP384r1MLKEM1024`, `ML-KEM-1024` | `ML-DSA-87` | `AES-256-GCM` | High-assurance NSA CNSA 2.0 compliance |

## What `post-quantum-check` audits

1. **System and developer runtimes** (`post-quantum-check system`): OpenSSL 3.5+, OpenSSH 10.0+, Python `ssl` and `cryptography`, Node.js 24.7+/26, and Go 1.24+.
2. **Live TLS endpoints** (`post-quantum-check tls`): Verifies TLS 1.3, hybrid `X25519MLKEM768` / `SecP384r1MLKEM1024` negotiation, and `TLS_AES_256_GCM_SHA384`.
3. **SSH infrastructure** (`post-quantum-check ssh` and `post-quantum-check ssh-keygen`): Inspects `~/.ssh` public keys, client and server configs, and live RFC 4253 remote KEXINIT offers; plans or generates hybrid keys across macOS, Linux, and Windows.
4. **Source code, reverse proxies, and dependencies** (`post-quantum-check scan`): Builds a Cryptographic Bill of Materials (CBOM) across application code, Nginx/Caddy/Envoy/HAProxy/Apache configs, `Dockerfile`, and package manifests.
5. **Combined multi-layer audits and CI/CD gating** (`post-quantum-check audit`): Outputs Terminal, JSON, Markdown, CycloneDX 1.6 CBOM, or SARIF 2.1.0 with severity gating via `--fail-on`.

## Inspect the active policy

```bash
post-quantum-check policy --profile hybrid
post-quantum-check policy --profile cnsa2 --format json
```
