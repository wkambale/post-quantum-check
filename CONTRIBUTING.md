# Contributing to Post-Quantum Check

Thank you for contributing to `pqc-check`. Every change should preserve zero runtime dependencies in core packages, strict static typing, secret redaction, and clear documentation.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,docs]"
```

## Verification before opening a pull request

Run all local checks before pushing:

```bash
ruff check .
black --check .
isort --check .
mypy pqc_check/ tests/
bandit -r pqc_check/ -ll
pytest --cov=pqc_check
mkdocs build --strict
```

## Pull request guidelines

- Link every pull request to a tracked GitHub issue (`Closes #<number>`).
- Keep changes focused and add unit tests maintaining at least 90% coverage.
- Never include real private keys, certificates, or production credentials in tests or fixtures.
- Update documentation under `docs/` whenever CLI commands, policy profiles, or reporters change.
