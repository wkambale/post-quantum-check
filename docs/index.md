# Post-Quantum Check (`pqc-check`)

Post-Quantum Check helps developers and platform teams prepare systems, TLS endpoints, SSH infrastructure, and codebases for NIST FIPS 203 (**ML-KEM**), NIST FIPS 204 (**ML-DSA**), and FIPS 197 (**AES-256-GCM**).

## Default hybrid transition vs CNSA 2.0

| Profile | Key exchange | Digital signatures | Symmetric encryption | Primary use case |
| --- | --- | --- | --- | --- |
| `hybrid` (default) | `X25519MLKEM768`, `mlkem768x25519-sha256` | `ML-DSA-65`, `ML-DSA-87` | `AES-256-GCM`, `ChaCha20-Poly1305` | Broad internet, enterprise, and zero-breakage migration |
| `cnsa2` | `SecP384r1MLKEM1024`, `ML-KEM-1024` | `ML-DSA-87` | `AES-256-GCM` | High-assurance NSA CNSA 2.0 compliance |

## Inspect the active policy

```bash
pqc-check policy --profile hybrid
pqc-check policy --profile cnsa2 --format json
```
