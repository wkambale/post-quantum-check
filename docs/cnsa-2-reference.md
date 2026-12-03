# NSA CNSA 2.0 reference

Post-Quantum Check aligns with both the December 2026 NSA, CISA, and ONCD advisory alongside the joint technology industry migration statement (**default `hybrid` profile**) and strict **NSA Commercial National Security Algorithm Suite 2.0 (`--profile cnsa2`)**.

## Hybrid transition vs strict CNSA 2.0

| Requirement | `--profile hybrid` (default) | `--profile cnsa2` |
| --- | --- | --- |
| TLS 1.3 key exchange | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024` | `SecP384r1MLKEM1024`, `MLKEM1024` |
| Application KEM (FIPS 203) | `ML-KEM-768` or `ML-KEM-1024` | `ML-KEM-1024` |
| Digital signatures (FIPS 204) | `ML-DSA-65` or `ML-DSA-87` | `ML-DSA-87` |
| Symmetric encryption (FIPS 197) | `AES-256-GCM` | `AES-256-GCM` |
| Cryptographic hashes | `SHA-256`, `SHA-384`, `SHA-512` | `SHA-384`, `SHA-512` |
| SSH key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` | `mlkem768x25519-sha256` |

## CNSA 2.0 timeline milestones

| Target date | Milestone |
| --- | --- |
| 2026-12 | NSA, CISA, and ONCD advisory and joint tech industry statement emphasize immediate hybrid `X25519 + ML-KEM` rollout alongside `ML-DSA` and `AES-256-GCM`. |
| 2027-01 | New acquisitions for web, cloud, networking, and software should support and prefer CNSA 2.0 algorithms. |
| 2030-01 | Software and firmware signing plus web and cloud services transition to exclusively CNSA 2.0 algorithms. |
| 2031-01 | Traditional networking equipment transitions to exclusively CNSA 2.0 algorithms. |
| 2033-01 | All remaining National Security Systems exclusively use CNSA 2.0 post-quantum algorithms. |

## Running a strict CNSA 2.0 audit

```bash
post-quantum-check policy --profile cnsa2
post-quantum-check audit . --hosts api.example.com --profile cnsa2 --format markdown --fail-on medium
```

Under `--profile cnsa2`:

- Endpoints negotiating `X25519MLKEM768` (ML-KEM-768) emit a `TLS-KEX-PROFILE-MISMATCH` warning recommending `SecP384r1MLKEM1024` or `MLKEM1024`.
- Endpoints negotiating `TLSv1.2` or non-`AES-256-GCM` TLS 1.3 cipher suites fail with `high` severity instead of warning.
- `assess_algorithm("ML-KEM-768", Profile.CNSA2)` and `assess_algorithm("ML-DSA-65", Profile.CNSA2)` guide upgrades to `ML-KEM-1024` and `ML-DSA-87`.
