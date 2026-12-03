#!/usr/bin/env bash
set -euo pipefail

# Post-Quantum Check (post-quantum-check) standalone zero-install readiness probe for macOS and Linux.
# Read-only: inspects OpenSSL, OpenSSH, runtimes, ~/.ssh keys, and optional TLS hosts.

echo "=== Post-Quantum Check (standalone POSIX audit) ==="
echo "Host OS: $(uname -s) $(uname -r)"
echo ""

echo "[1/4] OpenSSL"
if command -v openssl >/dev/null 2>&1; then
  openssl version
  if openssl list -kem-algorithms 2>/dev/null | grep -q "X25519MLKEM768"; then
    echo "  PASS: X25519MLKEM768 hybrid TLS/KEM supported"
  else
    echo "  WARN: X25519MLKEM768 not listed (upgrade to OpenSSL 3.5+)"
  fi
  if openssl list -signature-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then
    echo "  PASS: ML-DSA-65 / ML-DSA-87 signatures supported"
  else
    echo "  WARN: ML-DSA not listed (upgrade to OpenSSL 3.5+)"
  fi
else
  echo "  SKIP: openssl not found on PATH"
fi
echo ""

echo "[2/4] OpenSSH"
if command -v ssh >/dev/null 2>&1; then
  ssh -V 2>&1
  if ssh -Q kex 2>/dev/null | grep -qx "mlkem768x25519-sha256"; then
    echo "  PASS: mlkem768x25519-sha256 hybrid SSH KEX supported"
  elif ssh -Q kex 2>/dev/null | grep -q "sntrup761x25519-sha512"; then
    echo "  WARN: sntrup761x25519-sha512 supported; upgrade to OpenSSH 10.0+ for NIST ML-KEM"
  else
    echo "  FAIL: No post-quantum SSH KEX found (upgrade to OpenSSH 10.0+)"
  fi
  if ssh -Q key 2>/dev/null | grep -qx "ssh-mldsa44-ed25519@openssh.com"; then
    echo "  PASS: Hybrid ssh-mldsa44-ed25519@openssh.com auth keys supported"
  else
    echo "  INFO: Hybrid PQ SSH auth keys require OpenSSH 10.4+"
  fi
else
  echo "  SKIP: ssh not found on PATH"
fi
echo ""

echo "[3/4] Local SSH public keys (~/.ssh/*.pub)"
if [ -d "${HOME}/.ssh" ]; then
  found_keys=0
  for pub in "${HOME}/.ssh"/*.pub; do
    [ -e "$pub" ] || continue
    found_keys=1
    key_type="$(awk '{print $1}' "$pub" | head -n 1)"
    echo "  - $(basename "$pub"): ${key_type}"
  done
  if [ "$found_keys" -eq 0 ]; then
    echo "  INFO: No *.pub keys found in ${HOME}/.ssh"
  fi
else
  echo "  INFO: ${HOME}/.ssh does not exist"
fi
echo ""

echo "[4/4] Optional live TLS endpoint checks"
if [ "$#" -gt 0 ] && command -v openssl >/dev/null 2>&1; then
  for target in "$@"; do
    host="${target%%:*}"
    port="443"
    if [[ "$target" == *:* ]]; then
      port="${target##*:}"
    fi
    echo "  Probing ${host}:${port}..."
    out="$(openssl s_client -connect "${host}:${port}" -servername "${host}" \
      -groups X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256 </dev/null 2>&1 || true)"
    proto="$(printf '%s\n' "$out" | grep -E 'Protocol' | head -n 1 || true)"
    cipher="$(printf '%s\n' "$out" | grep -E 'Cipher is |Cipher\s*:' | head -n 1 || true)"
    group="$(printf '%s\n' "$out" | grep -E 'Negotiated TLS1\.3 group|Server Temp Key' | head -n 1 || true)"
    echo "    ${proto:-Protocol: unknown}"
    echo "    ${cipher:-Cipher: unknown}"
    echo "    ${group:-Group: unknown}"
  done
else
  echo "  Tip: pass hostnames as arguments to probe live TLS (e.g. ./scripts/post-quantum-check.sh cloudflare.com)"
fi
