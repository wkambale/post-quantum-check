# Quick start

Post-Quantum Check ships across five distribution channels so every engineering team can audit systems without adding runtime dependencies.

## Option 1: Python CLI (Python 3.12+)

```bash
pip install pqc-check
pqc-check system
pqc-check tls api.example.com
pqc-check ssh
pqc-check scan . --format cyclonedx --output cbom.json
pqc-check audit . --hosts api.example.com --format sarif --output pqc-report.sarif --fail-on high
```

You can also invoke it ephemerally with `uvx` or `pipx`:

```bash
uvx pqc-check audit . --skip-ssh
```

## Option 2: Node.js / TypeScript CLI (Node.js 22+)

```bash
npx pqc-check system
npx pqc-check tls api.example.com
npx pqc-check scan . --format markdown
npx pqc-check audit . --format sarif --output pqc-report.sarif --fail-on high
```

## Option 3: Standalone OS scripts (zero install)

For laptops, jump hosts, or locked-down servers without Python or Node.js installed:

```bash
# macOS and Linux read-only system, TLS, and SSH audit
bash scripts/pqc-check.sh --hosts api.example.com

# Cross-OS SSH upgrade helpers (dry-run by default; pass --apply to create keys)
bash scripts/ssh-upgrade-macos.sh
bash scripts/ssh-upgrade-linux.sh
```

```powershell
# Windows PowerShell read-only audit and SSH upgrade helper
pwsh -File scripts/pqc-check.ps1 -Hosts api.example.com
pwsh -File scripts/ssh-upgrade-windows.ps1
```

## Option 4: Docker container

```bash
docker build -t pqc-check .
docker run --rm -v "$PWD:/workspace:ro" pqc-check scan /workspace --format terminal --no-color
```

## Option 5: Reusable GitHub Action

```yaml
- name: Post-Quantum Check
  uses: wkambale/pqc-check@main
  with:
    command: scan
    path: .
    profile: hybrid
    format: sarif
    output: pqc-report.sarif
    fail-on: high
```

## Programmatic Python API

```python
from pqc_check import Profile, Severity, evaluate_exit_code, render_markdown, run_audit

report = run_audit(
    path=".",
    hosts=["api.example.com"],
    profile=Profile.HYBRID,
    include_ssh=False,
)
markdown = render_markdown(report)
exit_code = evaluate_exit_code(report, Severity.HIGH)
```

## Programmatic TypeScript API

```ts
import { renderCycloneDx, runAudit } from "pqc-check";

const report = await runAudit({
  path: ".",
  hosts: ["api.example.com"],
  profile: "hybrid",
  includeSsh: false,
});
const cbomJson = renderCycloneDx(report);
```
