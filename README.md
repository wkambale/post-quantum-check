# Post-Quantum Check (`post-quantum-check`)

Post-Quantum Check (`post-quantum-check`) is a zero-dependency post-quantum cryptography readiness auditor, Cryptographic Bill of Materials (CBOM) generator, and hybrid migration toolkit for developers and platform teams.

It prepares systems, TLS endpoints, SSH infrastructure, and repositories for NIST FIPS 203 (**ML-KEM**), NIST FIPS 204 (**ML-DSA**), and FIPS 197 (**AES-256-GCM**), maintaining hybrid **X25519 + ML-KEM** (`X25519MLKEM768` for TLS 1.3 and `mlkem768x25519-sha256` for OpenSSH) by default for zero-breakage transition, with an opt-in strict **NSA CNSA 2.0** profile (`--profile cnsa2`).

Documentation: [https://wkambale.github.io/post-quantum-check/](https://wkambale.github.io/post-quantum-check/)

## Design principles

- **Audit first, remediate explicitly**: Core audit commands (`system`, `tls`, `ssh`, `scan`, `audit`) are strictly read-only. Key generation (`ssh-keygen`) runs in dry-run mode by default and refuses to overwrite existing keys without `--force`.
- **Zero runtime dependencies**: Both the Python package (`post-quantum-check`, Python 3.12+) and the Node.js/TypeScript package (`packages/js/`, Node.js 22+) require zero third-party runtime dependencies.
- **Hybrid by default, CNSA 2.0 on demand**: Eliminates harvest-now, decrypt-later (HNDL) risk immediately with `X25519MLKEM768` and `mlkem768x25519-sha256` while preserving classical peer interoperability.
- **No secret leakage**: PEM private keys, passphrases, and secret-bearing metadata fields are redacted automatically before any report or log is emitted.

## Choose your installation method

### Python CLI (Python 3.12+)

```bash
pip install post-quantum-check
post-quantum-check audit . --hosts api.example.com --format terminal
```

### Node.js / TypeScript CLI (Node.js 22+)

```bash
npx post-quantum-check audit . --hosts api.example.com --format terminal
```

### Standalone OS scripts (zero install)

```bash
# macOS and Linux
bash scripts/post-quantum-check.sh --hosts api.example.com
bash scripts/ssh-upgrade-macos.sh
bash scripts/ssh-upgrade-linux.sh
```

```powershell
# Windows PowerShell
pwsh -File scripts/post-quantum-check.ps1 -Hosts api.example.com
pwsh -File scripts/ssh-upgrade-windows.ps1
```

### Docker container (GitHub Packages)

```bash
docker run --rm -v "$PWD:/workspace:ro" ghcr.io/wkambale/post-quantum-check:0.1.0 scan /workspace --format markdown
```

### Reusable GitHub Action

```yaml
- name: Run Post-Quantum Check
  uses: wkambale/post-quantum-check@v0.1.0
  with:
    command: scan
    path: .
    profile: hybrid
    format: sarif
    output: pqc-report.sarif
    fail-on: high
```

## Core commands

| Command | Purpose |
| --- | --- |
| `post-quantum-check policy` | Display active `hybrid` or `cnsa2` baseline and CNSA 2.0 milestones |
| `post-quantum-check system` | Audit local OpenSSL, OpenSSH, Python, Node.js, and Go runtimes |
| `post-quantum-check tls <host...>` | Probe live TLS endpoints for TLS 1.3, `X25519MLKEM768`, and `AES-256-GCM` |
| `post-quantum-check ssh` | Audit `~/.ssh` public keys, SSH configs, and optional remote SSH host KEX |
| `post-quantum-check ssh-keygen` | Plan or create hybrid `mldsa44-ed25519` or `ed25519` SSH keys across OSes |
| `post-quantum-check scan [path]` | Statically scan code, reverse-proxy configs, and manifests for CBOM |
| `post-quantum-check audit [path]` | Run combined audit across system, SSH, codebase, and optional TLS hosts |

All audit commands support `--profile hybrid|cnsa2`, `--format terminal|text|json|markdown|cyclonedx|sarif`, `--output <file>`, `--no-color`, and `--fail-on low|medium|high|critical`.

## Programmatic usage (Python)

```python
from post_quantum_check import Profile, render_cyclonedx, run_audit

report = run_audit(path=".", profile=Profile.HYBRID, include_ssh=False)
cbom_json = render_cyclonedx(report)
print(report.readiness_score())
```

## License

MIT. See [LICENSE](LICENSE).
