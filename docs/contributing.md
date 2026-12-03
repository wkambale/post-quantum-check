# Contributing

Contributions are welcome. Follow these guidelines to set up both the Python and Node.js/TypeScript development environments, adhere to code quality standards, and verify tests.

## Development setup

Clone the repository and install development tooling:

=== "Python (3.12+)"

    ```bash
    git clone https://github.com/wkambale/post-quantum-check.git
    cd post-quantum-check
    python3.12 -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev,docs]"
    ```

=== "Node.js / TypeScript (22+)"

    ```bash
    cd packages/js
    npm ci
    ```

## Code quality and security checks

Both packages must maintain **zero required runtime dependencies** and pass all static, type, security, and documentation checks before opening a pull request.

### Python verification

```bash
ruff check .
black --check .
isort --check .
mypy post_quantum_check/ tests/
bandit -r post_quantum_check/ -ll
pytest --cov=post_quantum_check --cov-report=term-missing
mkdocs build --strict
```

### Node.js / TypeScript verification

```bash
cd packages/js
npm run verify
npm audit --audit-level=high
```

The minimum coverage threshold is **90%** across both Python and TypeScript suites.

## Architecture invariants

All pull requests are validated automatically by `tests/unit/test_invariants.py`:

- Zero runtime dependencies in `pyproject.toml` and `packages/js/package.json`
- Python and npm package versions kept strictly in sync
- Zero secret leakage (PEM private keys and secret metadata redacted across all five reporters)
- Valid Python syntax across all documentation code snippets
- Valid POSIX syntax (`bash -n`) on all shell scripts under `scripts/`

## Code of conduct

Participation in this repository is governed by the [Code of Conduct](https://github.com/wkambale/post-quantum-check/blob/main/CODE_OF_CONDUCT.md).
