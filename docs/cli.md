# Command line interface

Post-Quantum Check provides identical CLI commands and output formats across both the Python package (`pip install post-quantum-check`) and the Node.js package (`npx post-quantum-check`).

## Global flags

```bash
post-quantum-check --version
post-quantum-check --help
```

All audit subcommands (`system`, `tls`, `ssh`, `scan`, `audit`) support:

| Flag | Values | Default | Description |
| --- | --- | --- | --- |
| `--profile` | `hybrid`, `cnsa2` | `hybrid` | Active post-quantum migration policy baseline |
| `--format` | `terminal`, `text`, `json`, `markdown`, `cyclonedx`, `sarif` | `terminal` | Deterministic output renderer |
| `--output` | `<file path>` | stdout | Write rendered report to disk (creates parent directories) |
| `--no-color` | boolean flag | auto (respects `NO_COLOR`) | Disable ANSI color sequences in terminal output |
| `--verbose` | boolean flag | `false` | Expand grouped codebase and dependency findings into per-file output |
| `-q`, `--quiet` | boolean flag | `false` | Suppress live step-by-step progress output on `stderr` |
| `--fail-on` | `low`, `medium`, `high`, `critical` | none | Exit with status `1` if any `warn` or `fail` finding meets threshold |

Codebase scanning commands (`scan` and `audit`) also support:

| Flag | Values | Default | Description |
| --- | --- | --- | --- |
| `--allow-broad-scan` | boolean flag | `false` | Allow recursive scanning of home (`~`) or broad OS directories |
| `--max-files` | positive integer | `5000` | Maximum number of source and manifest files to scan |

## Subcommands

### `policy`

Inspect the active algorithm baseline and NSA CNSA 2.0 milestones:

```bash
post-quantum-check policy --profile hybrid
post-quantum-check policy --profile cnsa2 --format json
```

### `system`

Audit local OpenSSL, OpenSSH, Python, Node.js, and Go runtimes:

```bash
post-quantum-check system --format terminal
post-quantum-check system --profile cnsa2 --fail-on high
```

### `tls`

Probe one or more live TLS endpoints for TLS 1.3, hybrid `X25519MLKEM768` / `SecP384r1MLKEM1024`, and `TLS_AES_256_GCM_SHA384`:

```bash
post-quantum-check tls api.example.com auth.example.com:8443
post-quantum-check tls internal.corp --ca-file /etc/ssl/corp-ca.pem --timeout 10
```

### `ssh`

Audit local `~/.ssh` public keys, client and server SSH configurations, and optional remote SSH host KEXINIT offers:

```bash
post-quantum-check ssh
post-quantum-check ssh --ssh-dir ~/.ssh --host bastion.example.com --port 22
```

### `ssh-keygen`

Generate a cross-OS SSH key upgrade plan (dry-run by default; pass `--apply` to execute and `--force` only to overwrite an existing file):

```bash
post-quantum-check ssh-keygen --mode auto --comment "alice@example.com"
post-quantum-check ssh-keygen --mode hybrid --output ~/.ssh/id_mldsa44_ed25519 --apply
```

### `scan`

Statically analyze source code, reverse-proxy configs, Dockerfiles, and dependency manifests to produce findings and a CycloneDX 1.6 CBOM:

```bash
post-quantum-check scan . --format cyclonedx --output cbom.json
post-quantum-check scan . --format sarif --output pqc-report.sarif --fail-on high
```

### `audit`

Run a combined multi-layer audit across local runtimes, SSH, codebase scan, and optional TLS hosts:

```bash
post-quantum-check audit . \
  --hosts api.example.com auth.example.com \
  --profile hybrid \
  --format markdown \
  --output pqc-audit.md \
  --fail-on high
```

Use `--skip-system`, `--skip-ssh`, or `--skip-scan` to focus CI jobs on specific layers. When `audit` is run from a home or OS root directory without `--allow-broad-scan`, it automatically skips the recursive codebase scan (`SCAN-SKIPPED-BROAD-PATH`) while still completing system, SSH, and TLS checks.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command succeeded and no finding breached `--fail-on` |
| `1` | One or more `warn` or `fail` findings met or exceeded `--fail-on` |
| `2` | Invalid CLI arguments or unknown command |
