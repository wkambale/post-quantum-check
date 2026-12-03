# CI/CD and SARIF gating

Integrate Post-Quantum Check into pull requests and scheduled security workflows to block regressions, publish GitHub Code Scanning alerts via SARIF 2.1.0, and archive CycloneDX 1.6 CBOM artifacts.

## GitHub Actions workflow with SARIF Code Scanning

```yaml
name: Post-Quantum Security Audit

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Run Post-Quantum Check (SARIF)
        id: pqc
        continue-on-error: true
        uses: wkambale/post-quantum-check@v0.1.0
        with:
          command: scan
          path: .
          profile: hybrid
          format: sarif
          output: pqc-report.sarif
          fail-on: high

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.pqc.outputs.report-path }}

      - name: Enforce severity gate
        if: steps.pqc.outputs.exit-code != '0'
        run: exit 1
```

## Generating a CycloneDX 1.6 CBOM artifact

```yaml
- name: Generate CycloneDX 1.6 CBOM
  uses: wkambale/post-quantum-check@v0.1.0
  with:
    command: audit
    path: .
    hosts: "api.example.com auth.example.com"
    profile: hybrid
    format: cyclonedx
    output: cbom.json
    skip-system: "true"
    skip-ssh: "true"
```

## Severity gating (`--fail-on`)

All audit subcommands (`system`, `tls`, `ssh`, `scan`, `audit`) support `--fail-on`:

| Flag | Fails (exit code `1`) when any `warn` or `fail` finding has severity |
| --- | --- |
| `--fail-on critical` | `critical` only |
| `--fail-on high` | `high` or `critical` (recommended default for CI) |
| `--fail-on medium` | `medium`, `high`, or `critical` |
| `--fail-on low` | `low`, `medium`, `high`, or `critical` |

Passing (`pass`) and skipped (`skip`) checks never trigger a non-zero exit code.

## Running via Docker in any CI system

```bash
docker run --rm \
  -v "$PWD:/workspace:ro" \
  ghcr.io/wkambale/post-quantum-check:0.1.0 audit /workspace \
  --skip-system \
  --skip-ssh \
  --format markdown \
  --fail-on high
```
