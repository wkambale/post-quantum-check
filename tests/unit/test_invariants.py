from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from post_quantum_check import (
    AuditReport,
    CheckStatus,
    CryptoAsset,
    Finding,
    Profile,
    Severity,
    Urgency,
    render_cyclonedx,
    render_json,
    render_markdown,
    render_sarif,
    render_terminal,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_PY_CODE_BLOCK_RE = re.compile(r"```python\n(.*?)```", re.DOTALL)
_EMOJI_RE = re.compile(
    "[" "\U0001f300-\U0001f9ff" "\U0001fa00-\U0001faff" "\u2600-\u27bf" "]"
)


def test_zero_runtime_dependencies_invariant() -> None:
    pyproject = tomllib.loads(
        (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert pyproject["project"].get("dependencies", []) == []

    pkg_json = json.loads(
        (REPO_ROOT / "packages" / "js" / "package.json").read_text(encoding="utf-8")
    )
    assert pkg_json.get("dependencies", {}) == {}
    assert pyproject["project"]["name"] == "post-quantum-check"
    assert pkg_json["name"] == "post-quantum-check"
    assert pyproject["project"]["version"] == pkg_json["version"]


def test_no_legacy_short_name_references_invariant() -> None:
    legacy_dash = "pqc" + "-check"
    legacy_under = "pqc" + "_check"
    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return
    for rel in proc.stdout.splitlines():
        path = REPO_ROOT / rel
        if not path.is_file() or rel == "packages/js/package-lock.json":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        assert legacy_dash not in text, f"Legacy name found in {rel}"
        assert legacy_under not in text, f"Legacy name found in {rel}"


def test_secret_redaction_invariant_across_all_reporters() -> None:
    canary = "SUPER_SECRET_CANARY_TOKEN_987654"
    pem_block = (
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{canary}\n"
        "-----END OPENSSH PRIVATE KEY-----"
    )
    report = AuditReport(
        tool_version="0.1.0",
        profile=Profile.HYBRID,
        generated_at="2026-12-03T12:00:00Z",
        findings=[
            Finding(
                id="INV-SECRET-TEST",
                title="Secret redaction check",
                category="ssh",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                urgency=Urgency.HNDL_IMMEDIATE,
                target="test-key",
                location="test-key:1",
                message=f"Encountered key {pem_block}",
                remediation=f"Never log {pem_block}",
                metadata={
                    "private_key": canary,
                    "api_key": canary,
                    "passphrase": canary,
                    "nested": {"secret": canary, "raw": pem_block},
                },
            )
        ],
        assets=[
            CryptoAsset(
                name=f"key {pem_block}",
                asset_type="ssh-key",
                primitive="ssh-signature",
                location=f"path {pem_block}",
                quantum_safe=False,
                recommended_replacement=f"replace {pem_block}",
            )
        ],
    )

    outputs = [
        render_terminal(report, color=True),
        render_terminal(report, color=False),
        render_json(report),
        render_markdown(report),
        render_cyclonedx(report),
        render_sarif(report),
    ]
    for rendered in outputs:
        assert canary not in rendered


def test_python_doc_code_blocks_are_valid_syntax() -> None:
    doc_files = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]
    total_blocks = 0
    for md_file in doc_files:
        text = md_file.read_text(encoding="utf-8")
        for idx, match in enumerate(_PY_CODE_BLOCK_RE.finditer(text), start=1):
            code = match.group(1)
            ast.parse(code, filename=f"{md_file.name}:block{idx}")
            total_blocks += 1
    assert total_blocks >= 2


def test_docs_and_community_files_editorial_hygiene() -> None:
    targets = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "CODE_OF_CONDUCT.md",
        REPO_ROOT / "SECURITY.md",
        *sorted((REPO_ROOT / "docs").glob("*.md")),
    ]
    for path in targets:
        text = path.read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Em dash found in {path.name}"
        assert "\u2013" not in text, f"En dash found in {path.name}"
        assert not _EMOJI_RE.search(text), f"Emoji found in {path.name}"


def test_mkdocs_nav_files_all_exist() -> None:
    mkdocs_text = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    referenced = re.findall(r":\s+([a-z0-9_-]+\.md)\s*$", mkdocs_text, re.MULTILINE)
    assert len(referenced) >= 7
    for rel in referenced:
        assert (REPO_ROOT / "docs" / rel).is_file(), f"Missing doc page docs/{rel}"


@pytest.mark.skipif(
    os.name != "posix" or shutil.which("bash") is None,
    reason="POSIX bash syntax validation runs on POSIX hosts",
)
def test_all_posix_shell_scripts_pass_bash_syntax_check() -> None:
    scripts = sorted((REPO_ROOT / "scripts").glob("*.sh"))
    assert len(scripts) >= 3
    for script in scripts:
        proc = subprocess.run(
            ["bash", "-n", str(script)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"Syntax error in {script.name}: {proc.stderr}"
