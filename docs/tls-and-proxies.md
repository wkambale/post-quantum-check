# TLS and reverse proxies

Enabling hybrid `X25519MLKEM768` on TLS 1.3 terminators immediately eliminates harvest-now, decrypt-later (HNDL) risk for web and API traffic while remaining backward-compatible with classical `X25519` and `prime256v1` clients.

## Auditing live TLS endpoints

```bash
# Audit public endpoints under the default hybrid profile
post-quantum-check tls api.example.com auth.example.com

# Audit an internal service with a private CA bundle under strict CNSA 2.0
post-quantum-check tls internal.corp:8443 --ca-file /etc/ssl/corp-ca.pem --profile cnsa2 --fail-on high
```

`post-quantum-check tls` probes using OpenSSL 3.5+ (`openssl s_client -groups X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1`) when available and falls back to Python `ssl` or Node.js `node:tls`. It verifies:

1. **Protocol version**: TLS 1.3 required for hybrid PQC key exchange (TLS 1.0 and 1.1 fail critically).
2. **Key exchange group**: `X25519MLKEM768` (or `SecP384r1MLKEM1024` for `--profile cnsa2`).
3. **Symmetric cipher**: `TLS_AES_256_GCM_SHA384`.

## Reverse proxy configurations

### Nginx (OpenSSL 3.5+)

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
```

### Apache HTTP Server (`mod_ssl` with OpenSSL 3.5+)

```apache
SSLProtocol -all +TLSv1.3
SSLOpenSSLConfCmd Curves X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1
SSLOpenSSLConfCmd Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```

### HAProxy (OpenSSL 3.5+)

```haproxy
global
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```

### Caddy (built with Go 1.24+)

Go 1.24+ enables `X25519MLKEM768` by default in `crypto/tls`, so Caddy built with Go 1.24+ automatically negotiates hybrid PQC on TLS 1.3 endpoints:

```caddyfile
api.example.com {
    tls {
        protocols tls1.3
        curves x25519mlkem768 x25519 secp384r1
    }
    reverse_proxy 127.0.0.1:8080
}
```

### Envoy (BoringSSL / AWS-LC)

```yaml
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    ecdh_curves:
      - X25519MLKEM768
      - X25519
      - P-256
```

## Application runtime minimums

| Runtime / Library | Minimum PQC-ready version | Notes |
| --- | --- | --- |
| OpenSSL | 3.5.0+ | Native FIPS 203 ML-KEM, FIPS 204 ML-DSA, and `X25519MLKEM768` |
| Python | 3.12+ (linked against OpenSSL 3.5+) + `cryptography>=50.0.2` | Native `ML-KEM` and `ML-DSA` in `cryptography` |
| Node.js | 24.7+ LTS or 26+ | Native `ml-kem-768/1024`, `ml-dsa-65/87`, and OpenSSL 3.5+ TLS |
| Go | 1.24+ | Built-in `crypto/mlkem` and default `X25519MLKEM768` in `crypto/tls` |
| Rust (`rustls`) | `0.23.20+` (`aws-lc-rs`) | Default `X25519MLKEM768` hybrid TLS 1.3 |
| Java | JDK 24+ or Bouncy Castle `1.79+` | Finalized FIPS 203/204 JCA providers |
