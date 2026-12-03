# Hybrid transition guide

Following the December 2026 NSA, CISA, and ONCD guidance alongside the joint technology industry migration statement, Post-Quantum Check defaults to the `hybrid` profile.

## Why hybrid `X25519 + ML-KEM` comes first

Adversaries can record encrypted TLS and SSH traffic today and decrypt it later once a cryptographically relevant quantum computer (CRQC) exists. This threat is known as **harvest-now, decrypt-later (HNDL)**.

Hybrid key exchange combines a battle-tested classical elliptic curve (`X25519`) with NIST FIPS 203 (`ML-KEM-768`):

- **TLS 1.3**: `X25519MLKEM768` (supported in OpenSSL 3.5+, BoringSSL, Chrome, Firefox, Safari, Go 1.24+, Node.js 24.7+/26, Nginx, Caddy, Envoy, and HAProxy).
- **OpenSSH**: `mlkem768x25519-sha256` (default in OpenSSH 10.0+).

Security holds as long as **either** `X25519` or `ML-KEM-768` remains unbroken. Because TLS 1.3 and OpenSSH negotiate key exchange lists gracefully, enabling `X25519MLKEM768` and `mlkem768x25519-sha256` ahead of classical `X25519` protects modern clients immediately without breaking legacy clients.

## Recommended four-step migration order

1. **Eliminate HNDL on transport first (immediate priority)**:
   - Enable `X25519MLKEM768` on load balancers, CDNs, reverse proxies, and API gateways.
   - Upgrade OpenSSH clients and bastion hosts to OpenSSH 10.0+ (`mlkem768x25519-sha256`).
2. **Standardize symmetric encryption on `AES-256-GCM`**:
   - Retire `MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, and `ECB` immediately.
   - Replace `AES-128` and `CBC` modes with authenticated `AES-256-GCM` (`TLS_AES_256_GCM_SHA384` in TLS 1.3, `aes256-gcm@openssh.com` in SSH).
3. **Adopt FIPS 203 (`ML-KEM`) for application-layer key wrapping and data at rest**:
   - Use `ML-KEM-768` (or `ML-KEM-1024` for CNSA 2.0) to wrap per-message or per-record `AES-256-GCM` keys where long-lived confidentiality matters.
4. **Roll out FIPS 204 (`ML-DSA`) for authentication and code signing**:
   - Digital signatures are not retroactively broken by HNDL (an attacker cannot forge a past timestamped signature after the fact), making signatures the second wave after transport confidentiality.
   - Adopt `ML-DSA-65` (hybrid profile) or `ML-DSA-87` (CNSA 2.0) for webhook signing, artifact signing, internal PKI, and OpenSSH 10.4+ hybrid `mldsa44-ed25519` keys.

## Finding urgency levels

`post-quantum-check` tags every finding with an `urgency` field so teams fix HNDL risks before lower-priority hygiene items:

| Urgency | Meaning | Examples |
| --- | --- | --- |
| `hndl_immediate` | Fix first to stop harvest-now, decrypt-later exposure or broken crypto | Classical-only TLS/SSH KEX, TLS 1.0/1.1, MD5/SHA-1, ECB, RSA encryption |
| `transition_soon` | Plan upgrades in the next release cycle | Pre-PQC runtimes, classical-only signatures, hybrid ML-KEM-768 under `cnsa2` |
| `hygiene` | Defense-in-depth symmetric hardening | AES-128 or CBC modes, non-AES-256-GCM TLS 1.3 cipher preference |
| `compliant` | Meets active policy profile | `X25519MLKEM768`, `mlkem768x25519-sha256`, `AES-256-GCM`, `ML-DSA-65/87` |
