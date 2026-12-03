<div align="center">
  <h1>Post-Quantum Check</h1>
  <p><b>Zero-dependency post-quantum cryptography readiness auditor, CBOM generator, and hybrid migration toolkit for ML-KEM, ML-DSA, AES-256-GCM, and X25519MLKEM768</b></p>

  [![PyPI version](https://img.shields.io/pypi/v/post-quantum-check.svg)](https://pypi.org/project/post-quantum-check/)
  [![npm version](https://img.shields.io/npm/v/post-quantum-check.svg)](https://www.npmjs.com/package/post-quantum-check)
  [![Python versions](https://img.shields.io/pypi/pyversions/post-quantum-check.svg)](https://pypi.org/project/post-quantum-check/)
  [![Node.js version](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](https://www.npmjs.com/package/post-quantum-check)
  [![Build status](https://github.com/wkambale/post-quantum-check/actions/workflows/ci.yml/badge.svg)](https://github.com/wkambale/post-quantum-check/actions)
  [![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
</div>

Post-Quantum Check (`0.1.1`) prepares systems, TLS endpoints, SSH infrastructure, and repositories for NIST FIPS 203 (**ML-KEM**), NIST FIPS 204 (**ML-DSA**), and FIPS 197 (**AES-256-GCM**). It defaults to hybrid **X25519 + ML-KEM** (`X25519MLKEM768` for TLS 1.3 and `mlkem768x25519-sha256` for OpenSSH) for zero-breakage transition, with an opt-in strict **NSA CNSA 2.0** profile (`--profile cnsa2`).

- **PyPI package:** [post-quantum-check](https://pypi.org/project/post-quantum-check/) (Python 3.12+, zero runtime dependencies, imported as `post_quantum_check`)
- **npm package:** [post-quantum-check](https://www.npmjs.com/package/post-quantum-check) (Node.js 22+, zero runtime dependencies)
- **Container image:** `ghcr.io/wkambale/post-quantum-check:0.1.1`
- **Documentation:** [https://wkambale.github.io/post-quantum-check/](https://wkambale.github.io/post-quantum-check/)

## Installation and quickstart

### Python (PyPI)

```bash
pip install post-quantum-check
post-quantum-check audit . --hosts api.example.com --format terminal
```

### Node.js (npm)

```bash
npx post-quantum-check audit . --hosts api.example.com --format terminal
```

### Docker (GitHub Packages)

```bash
docker run --rm -v "$PWD:/workspace:ro" ghcr.io/wkambale/post-quantum-check:0.1.1 scan /workspace --format markdown
```

### Standalone OS scripts

```bash
# macOS and Linux
bash scripts/post-quantum-check.sh api.example.com
bash scripts/ssh-upgrade-macos.sh
bash scripts/ssh-upgrade-linux.sh
```

```powershell
# Windows PowerShell
pwsh -File scripts/post-quantum-check.ps1
pwsh -File scripts/ssh-upgrade-windows.ps1
```

### GitHub Action (CI/CD and SARIF)

```yaml
- name: Run Post-Quantum Check
  uses: wkambale/post-quantum-check@v0.1.1
  with:
    command: scan
    path: .
    profile: hybrid
    format: sarif
    output: pqc-report.sarif
    fail-on: high
```

## Commands

| Command | Purpose |
| --- | --- |
| `post-quantum-check policy` | Display active `hybrid` or `cnsa2` baseline and CNSA 2.0 milestones |
| `post-quantum-check system` | Audit local OpenSSL, OpenSSH, Python, Node.js, and Go runtimes |
| `post-quantum-check tls <host...>` | Probe live TLS endpoints for TLS 1.3, `X25519MLKEM768`, and `AES-256-GCM` |
| `post-quantum-check ssh` | Audit `~/.ssh` public keys, SSH configs, and optional remote SSH host KEX |
| `post-quantum-check ssh-keygen` | Plan or create hybrid `mldsa44-ed25519` or `ed25519` SSH keys (dry-run by default) |
| `post-quantum-check scan [path]` | Statically scan source code, reverse-proxy configs, and manifests for CBOM |
| `post-quantum-check audit [path]` | Run combined audit across system, SSH, codebase, and optional TLS hosts |

All audit commands support `--profile hybrid|cnsa2`, `--format terminal|text|json|markdown|cyclonedx|sarif`, `--output <file>`, `--no-color`, `--verbose`, `--quiet`, and `--fail-on low|medium|high|critical`. Codebase scans (`scan` and `audit`) automatically skip hidden directories (except `.github`), Python virtual environments, unreadable paths, and broad home or system directories (override with `--allow-broad-scan` or `--max-files <n>`).

## Programmatic usage

```python
from post_quantum_check import Profile, render_cyclonedx, run_audit

report = run_audit(path=".", profile=Profile.HYBRID, include_ssh=False)
cbom_json = render_cyclonedx(report)
print(report.readiness_score())
```

## License

MIT License. Copyright (c) 2026 Wesley Kambale. See [LICENSE](LICENSE) for more details.
