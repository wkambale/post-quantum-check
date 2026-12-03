# Security policy

## Supported versions

Security updates are provided for the latest minor release on the `main` branch.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories for `wkambale/post-quantum-check`. Include:

- Affected component (`post_quantum_check`, `packages/js`, `scripts/`, or `action.yml`)
- Steps to reproduce and potential security impact
- Suggested fix or mitigation, if available

We aim to acknowledge reports within 48 hours and publish coordinated fixes promptly.

## Security invariants

- Audit commands are strictly read-only and never execute untrusted code from scanned repositories.
- Private key blocks, passphrases, and secret metadata are redacted from all findings and reports.
- Core packages ship with zero required third-party runtime dependencies.
