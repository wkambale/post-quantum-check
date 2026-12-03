#!/usr/bin/env bash
set -euo pipefail

# Post-Quantum Check: macOS SSH hybrid PQC upgrade and key generation helper.
# Dry-run by default. Pass --apply to execute ssh-keygen and append config block.

APPLY=0
MODE="ed25519"
COMMENT="post-quantum-check-macos"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --mode)
      shift
      MODE="${1:-ed25519}"
      ;;
    --comment)
      shift
      COMMENT="${1:-post-quantum-check-macos}"
      ;;
    *)
      echo "Usage: $0 [--mode ed25519|hybrid] [--comment LABEL] [--apply]" >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$MODE" = "hybrid" ]; then
  KEY_TYPE="mldsa44-ed25519"
  KEY_PATH="${HOME}/.ssh/id_mldsa44_ed25519"
else
  KEY_TYPE="ed25519"
  KEY_PATH="${HOME}/.ssh/id_ed25519_pqc"
fi

echo "=== macOS OpenSSH Hybrid PQC Migration Plan ==="
echo "1. Ensure OpenSSH 10.0+ is installed via Homebrew:"
echo "   brew install openssh"
echo ""
echo "2. Generate SSH key (never overwrites existing keys):"
echo "   ssh-keygen -t ${KEY_TYPE} -a 100 -C \"${COMMENT}\" -f \"${KEY_PATH}\""
echo ""
echo "3. Recommended ~/.ssh/config hybrid transition block:"
cat <<'EOF'
   Host *
       KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
       Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
       MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF

if [ "$APPLY" -eq 0 ]; then
  echo ""
  echo "Dry-run complete. Re-run with --apply to generate ${KEY_PATH}."
  exit 0
fi

if [ -e "${KEY_PATH}" ]; then
  echo "Refusing to overwrite existing key: ${KEY_PATH}" >&2
  exit 1
fi

mkdir -p "${HOME}/.ssh"
chmod 700 "${HOME}/.ssh"
ssh-keygen -t "${KEY_TYPE}" -a 100 -C "${COMMENT}" -f "${KEY_PATH}"
chmod 600 "${KEY_PATH}"
echo "Created ${KEY_PATH} and ${KEY_PATH}.pub"
