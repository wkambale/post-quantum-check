<#
.SYNOPSIS
Post-Quantum Check: Windows Win32-OpenSSH hybrid PQC key generation and hardening helper.

.DESCRIPTION
Dry-run by default. Pass -Apply to generate a new SSH key without overwriting existing files.
#>
[CmdletBinding()]
param(
    [ValidateSet("ed25519", "hybrid")]
    [string]$Mode = "ed25519",
    [string]$Comment = "post-quantum-check-windows",
    [switch]$Apply
)

$ErrorActionPreference = "Stop"

$sshDir = Join-Path $env:USERPROFILE ".ssh"
if ($Mode -eq "hybrid") {
    $keyType = "mldsa44-ed25519"
    $keyPath = Join-Path $sshDir "id_mldsa44_ed25519"
} else {
    $keyType = "ed25519"
    $keyPath = Join-Path $sshDir "id_ed25519_pqc"
}

Write-Host "=== Windows OpenSSH Hybrid PQC Migration Plan ==="
Write-Host "1. Upgrade Win32-OpenSSH to 10.0+:"
Write-Host "   winget install --id Microsoft.OpenSSH.Beta"
Write-Host ""
Write-Host "2. Generate SSH key:"
Write-Host "   ssh-keygen -t $keyType -a 100 -C `"$Comment`" -f `"$keyPath`""
Write-Host ""
Write-Host "3. Recommended $sshDir\config hybrid transition block:"
Write-Host "   Host *"
Write-Host "       KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
Write-Host "       Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com"
Write-Host "       MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"

if (-not $Apply) {
    Write-Host ""
    Write-Host "Dry-run complete. Re-run with -Apply to generate $keyPath."
    exit 0
}

if (Test-Path $keyPath) {
    throw "Refusing to overwrite existing key: $keyPath"
}

if (-not (Test-Path $sshDir)) {
    New-Item -ItemType Directory -Path $sshDir | Out-Null
}

& ssh-keygen -t $keyType -a 100 -C $Comment -f $keyPath
Write-Host "Created $keyPath and $keyPath.pub"
