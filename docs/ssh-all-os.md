# SSH across all operating systems

OpenSSH 10.0+ enables hybrid post-quantum key exchange (`mlkem768x25519-sha256`) by default, and OpenSSH 10.4+ adds hybrid post-quantum authentication keys (`mldsa44-ed25519`).

## Step 1: Audit local SSH keys, configs, and remote servers

```bash
# Audit local ~/.ssh keys and client/server SSH configs
post-quantum-check ssh

# Probe a remote bastion or Git server for mlkem768x25519-sha256 and aes256-gcm@openssh.com
post-quantum-check ssh --host bastion.example.com --port 22
```

The remote host probe speaks RFC 4253 `SSH_MSG_KEXINIT` directly over TCP without authenticating or attempting login.

## Step 2: Generate a dry-run key plan

`post-quantum-check ssh-keygen` inspects your local `ssh -Q key` capabilities, recommends `mldsa44-ed25519` on OpenSSH 10.4+ (or `ed25519` as a safe transition fallback on older OpenSSH), and prints exact commands without touching disk:

```bash
# Dry-run (default)
post-quantum-check ssh-keygen --comment "alice@company.com"

# Execute key creation (refuses to overwrite existing keys unless --force is passed)
post-quantum-check ssh-keygen --comment "alice@company.com" --apply
```

## OS-specific upgrade and key generation guides

### macOS

Apple's built-in `/usr/bin/ssh` can lag behind upstream OpenSSH releases. Install OpenSSH 10.4+ via Homebrew and ensure `/opt/homebrew/bin` (Apple Silicon) or `/usr/local/bin` (Intel) appears first in `PATH`:

```bash
brew install openssh
which ssh && ssh -V
ssh -Q kex | grep mlkem768x25519-sha256
```

Run the standalone macOS helper script (dry-run by default):

```bash
bash scripts/ssh-upgrade-macos.sh
bash scripts/ssh-upgrade-macos.sh --apply
```

### Linux (Ubuntu, Debian, Fedora, RHEL, Arch)

Upgrade `openssh-client` and `openssh-server` to 10.0+ (10.4+ for hybrid `mldsa44-ed25519` keys):

```bash
# Debian / Ubuntu
sudo apt-get update && sudo apt-get install -y openssh-client openssh-server

# Fedora / RHEL
sudo dnf upgrade -y openssh-clients openssh-server

# Verify hybrid KEX support
ssh -V
ssh -Q kex | grep mlkem768x25519-sha256
```

Run the standalone Linux helper script:

```bash
bash scripts/ssh-upgrade-linux.sh
bash scripts/ssh-upgrade-linux.sh --apply
```

### Windows (PowerShell / Win32-OpenSSH)

Upgrade Win32-OpenSSH via `winget` to 10.0+ so Windows clients negotiate `mlkem768x25519-sha256`:

```powershell
winget install --id Microsoft.OpenSSH.Preview --source winget
ssh -V
ssh -Q kex | Select-String "mlkem768x25519-sha256"
```

Run the standalone Windows PowerShell helper script:

```powershell
pwsh -File scripts/ssh-upgrade-windows.ps1
pwsh -File scripts/ssh-upgrade-windows.ps1 -Apply
```

## Recommended client `~/.ssh/config` hardening

```sshconfig
Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
    Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com,ssh-ed25519,sk-ssh-ed25519@openssh.com
```

## Recommended server `/etc/ssh/sshd_config.d/90-pqc-hybrid.conf`

Always validate syntax with `sudo sshd -t` before reloading `sshd`:

```sshconfig
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
```
