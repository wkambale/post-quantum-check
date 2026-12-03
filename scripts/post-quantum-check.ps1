<#
.SYNOPSIS
Post-Quantum Check (post-quantum-check) standalone zero-install readiness audit for Windows.

.DESCRIPTION
Read-only probe checking Win32-OpenSSH, OpenSSL (if installed), Node.js, Python, Go,
and local %USERPROFILE%\.ssh public key inventory without modifying system files.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Continue"

Write-Host "=== Post-Quantum Check (Windows PowerShell audit) ==="
Write-Host "OS: $([System.Environment]::OSVersion.VersionString)"
Write-Host ""

Write-Host "[1/4] OpenSSH"
$sshCmd = Get-Command ssh -ErrorAction SilentlyContinue
if ($sshCmd) {
    $sshVer = (& ssh -V 2>&1 | Out-String).Trim()
    Write-Host "  $sshVer"
    $kexList = (& ssh -Q kex 2>$null)
    if ($kexList -contains "mlkem768x25519-sha256") {
        Write-Host "  PASS: mlkem768x25519-sha256 hybrid SSH KEX supported"
    } elseif ($kexList | Where-Object { $_ -like "sntrup761x25519-sha512*" }) {
        Write-Host "  WARN: sntrup761x25519-sha512 supported; upgrade Win32-OpenSSH to 10.0+ for ML-KEM"
    } else {
        Write-Host "  FAIL: No post-quantum SSH KEX found (upgrade Win32-OpenSSH to 10.0+)"
    }
} else {
    Write-Host "  SKIP: ssh not found on PATH"
}
Write-Host ""

Write-Host "[2/4] OpenSSL"
$osslCmd = Get-Command openssl -ErrorAction SilentlyContinue
if ($osslCmd) {
    Write-Host "  $(& openssl version)"
    $kems = (& openssl list -kem-algorithms 2>$null | Out-String)
    if ($kems -match "X25519MLKEM768") {
        Write-Host "  PASS: X25519MLKEM768 supported"
    } else {
        Write-Host "  WARN: X25519MLKEM768 not listed (upgrade to OpenSSL 3.5+)"
    }
} else {
    Write-Host "  INFO: openssl CLI not installed on PATH"
}
Write-Host ""

Write-Host "[3/4] Local SSH public keys ($env:USERPROFILE\.ssh\*.pub)"
$sshDir = Join-Path $env:USERPROFILE ".ssh"
if (Test-Path $sshDir) {
    $pubs = Get-ChildItem -Path $sshDir -Filter "*.pub" -ErrorAction SilentlyContinue
    if ($pubs) {
        foreach ($pub in $pubs) {
            $firstLine = (Get-Content -Path $pub.FullName -TotalCount 1 -ErrorAction SilentlyContinue)
            $keyType = if ($firstLine) { ($firstLine -split "\s+")[0] } else { "unknown" }
            Write-Host "  - $($pub.Name): $keyType"
        }
    } else {
        Write-Host "  INFO: No *.pub keys found in $sshDir"
    }
} else {
    Write-Host "  INFO: $sshDir does not exist"
}
Write-Host ""

Write-Host "[4/4] Developer runtimes"
foreach ($rt in @("python", "node", "go")) {
    $cmd = Get-Command $rt -ErrorAction SilentlyContinue
    if ($cmd) {
        $ver = switch ($rt) {
            "python" { (& python --version 2>&1 | Out-String).Trim() }
            "node" { "Node.js $((& node --version 2>&1 | Out-String).Trim())" }
            "go" { (& go version 2>&1 | Out-String).Trim() }
        }
        Write-Host "  - $ver"
    }
}
