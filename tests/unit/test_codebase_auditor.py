from __future__ import annotations

import json
from pathlib import Path

import pytest

from post_quantum_check import CheckStatus, Profile, Severity, scan_codebase
from post_quantum_check.cli import main


def test_scan_codebase_detects_vulnerable_and_pqc_ready_patterns(
    tmp_path: Path,
) -> None:
    (tmp_path / "legacy.py").write_text(
        "\n".join(
            [
                "import hashlib",
                "digest = hashlib.md5(b'data').hexdigest()",
                "mode = modes.ECB()",
                "cbc = modes.CBC(iv)",
                "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                "kex = X25519PrivateKey.generate()",
                "sig = Ed25519PrivateKey.generate()",
                "old_tls = ssl.PROTOCOL_TLSv1_1",
                "ignored = hashlib.sha1(b'legacy')  # post-quantum-check: ignore",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "modern.py").write_text(
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "GROUP = 'X25519MLKEM768'\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text(
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["cryptography>=42.0.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "engines": {"node": ">=20.0.0"},
                "dependencies": {"node-forge": "^1.3.1"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text("module demo\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM node:20-alpine\n", encoding="utf-8")
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "bad.py").write_text(
        "hashlib.md5(b'ignored')\n", encoding="utf-8"
    )
    (tmp_path / ".pqcignore").write_text("ignored_dir/\n", encoding="utf-8")
    (tmp_path / "binary.py").write_bytes(b"\x00\x01\x02hashlib.md5")

    findings, assets = scan_codebase(tmp_path, profile=Profile.HYBRID)
    by_id = {f.id: f for f in findings}

    assert by_id["CODE-LEGACY-HASH"].severity == Severity.CRITICAL
    assert by_id["CODE-BROKEN-CIPHER"].severity == Severity.CRITICAL
    assert by_id["CODE-WEAK-SYMMETRIC"].status == CheckStatus.WARN
    assert by_id["CODE-LEGACY-TLS"].severity == Severity.CRITICAL
    assert by_id["CODE-RSA-USAGE"].severity == Severity.HIGH
    assert by_id["CODE-CLASSICAL-ECDH"].status == CheckStatus.WARN
    assert by_id["CODE-CLASSICAL-SIGNATURE"].status == CheckStatus.WARN
    assert by_id["INFRA-TLS-CURVES-CLASSICAL"].status == CheckStatus.FAIL
    assert by_id["CODE-PQC-READY"].status == CheckStatus.PASS
    assert by_id["DEP-PYTHON-CRYPTOGRAPHY"].status == CheckStatus.WARN
    assert by_id["DEP-NODE-ENGINE"].status == CheckStatus.WARN
    assert by_id["DEP-JS-LEGACY-CRYPTO"].status == CheckStatus.WARN
    assert by_id["DEP-GO-VERSION"].status == CheckStatus.WARN
    assert by_id["INFRA-DOCKER-PRE-PQC-BASE"].status == CheckStatus.WARN

    # Ignored directory and binary file were not scanned
    assert all("ignored_dir" not in (f.location or "") for f in findings)
    assert all("binary.py" not in (f.location or "") for f in findings)
    assert len(assets) >= 10


def test_scan_codebase_modern_manifests_single_file_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "modern"\n[project.optional-dependencies]\npqc = ["cryptography>=50.0.2"]\n',
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text("module modern\n\ngo 1.25\n", encoding="utf-8")
    (tmp_path / "nginx.conf").write_text(
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
        encoding="utf-8",
    )

    findings, _ = scan_codebase(tmp_path)
    by_id = {f.id: f for f in findings}
    assert by_id["DEP-PYTHON-CRYPTOGRAPHY"].status == CheckStatus.PASS
    assert by_id["DEP-GO-VERSION"].status == CheckStatus.PASS
    assert "INFRA-TLS-CURVES-CLASSICAL" not in by_id

    # Scanning a single file works cleanly
    single_findings, _ = scan_codebase(tmp_path / "nginx.conf")
    assert any(f.id == "CODE-PQC-READY" for f in single_findings)

    with pytest.raises(FileNotFoundError):
        scan_codebase(tmp_path / "does-not-exist")

    assert main(["scan", str(tmp_path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["readiness_score"] == 100


def test_scan_codebase_audits_requirements_cargo_and_pom(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "# comment\ncryptography==41.0.7\npycryptodome>=3.20\n",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\n[dependencies]\nrustls = "0.22.4"\nml-kem = "0.2"\n',
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.bouncycastle</groupId>"
        "<artifactId>bcprov-jdk18on</artifactId>"
        "<version>1.76</version>"
        "</dependency></dependencies></project>\n",
        encoding="utf-8",
    )

    findings, assets = scan_codebase(tmp_path)
    by_id = {f.id: f for f in findings}
    assert by_id["DEP-PYTHON-CRYPTOGRAPHY"].status == CheckStatus.WARN
    assert by_id["DEP-PYTHON-LEGACY-CRYPTO"].status == CheckStatus.WARN
    assert by_id["DEP-RUST-RUSTLS"].status == CheckStatus.WARN
    assert by_id["DEP-RUST-PQC"].status == CheckStatus.PASS
    assert by_id["DEP-JAVA-BOUNCYCASTLE"].status == CheckStatus.WARN
    assert len(assets) >= 5

    # Modern Cargo.toml and pom.xml pass cleanly
    modern_dir = tmp_path / "modern"
    modern_dir.mkdir()
    (modern_dir / "Cargo.toml").write_text(
        '[dependencies]\nrustls = { version = "0.23.25" }\n',
        encoding="utf-8",
    )
    (modern_dir / "pom.xml").write_text(
        "<dependency><artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency>",
        encoding="utf-8",
    )
    modern_findings, _ = scan_codebase(modern_dir)
    modern_by_id = {f.id: f for f in modern_findings}
    assert modern_by_id["DEP-RUST-RUSTLS"].status == CheckStatus.PASS
    assert modern_by_id["DEP-JAVA-BOUNCYCASTLE"].status == CheckStatus.PASS


def test_scan_skips_hidden_dirs_venvs_unreadable_and_enforces_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os
    import stat

    from post_quantum_check import is_broad_system_path, run_audit

    # Hidden dir (.cache) should be skipped, but .github should still be scanned
    (tmp_path / ".cache").mkdir()
    (tmp_path / ".cache" / "cached.py").write_text(
        "hashlib.md5(b'skip')\n", encoding="utf-8"
    )
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "cipher: aes-256-gcm\n", encoding="utf-8"
    )

    # Custom-named virtualenv detected via pyvenv.cfg
    custom_venv = tmp_path / "cancerVenv"
    (custom_venv / "lib" / "python3.12").mkdir(parents=True)
    (custom_venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (custom_venv / "lib" / "python3.12" / "bad.py").write_text(
        "hashlib.md5(b'venv')\n", encoding="utf-8"
    )

    # Project files
    (tmp_path / "a.py").write_text(
        "import hashlib\nhashlib.md5(b'a')\n", encoding="utf-8"
    )
    (tmp_path / "b.py").write_text(
        "import hashlib\nhashlib.md5(b'b')\n", encoding="utf-8"
    )
    (tmp_path / "c.py").write_text(
        "import hashlib\nhashlib.md5(b'c')\n", encoding="utf-8"
    )

    unreadable = tmp_path / "locked_dir"
    unreadable.mkdir()
    (unreadable / "secret.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")
    locked = False
    if os.name == "posix" and getattr(os, "geteuid", lambda: 1)() != 0:
        os.chmod(unreadable, 0)
        locked = True

    try:
        findings, _ = scan_codebase(tmp_path)
        locs = [f.location or "" for f in findings]
        assert all(".cache" not in loc for loc in locs)
        assert all("cancerVenv" not in loc for loc in locs)
        assert any(".github/workflows/ci.yml" in loc for loc in locs)
        if locked:
            assert any(f.id == "SCAN-SKIPPED-UNREADABLE" for f in findings)

        limited, _ = scan_codebase(tmp_path, max_files=2)
        assert any(f.id == "SCAN-FILE-LIMIT-REACHED" for f in limited)
    finally:
        if locked:
            os.chmod(unreadable, stat.S_IRWXU)

    # Broad system and home directory guards
    home = Path.home()
    assert is_broad_system_path(home) is True
    assert is_broad_system_path(Path("/").resolve()) is True
    assert is_broad_system_path(tmp_path) is False

    with pytest.raises(ValueError, match="Refusing to recursively scan"):
        scan_codebase(home)

    assert main(["scan", str(home), "--quiet"]) == 2
    assert "Refusing to recursively scan" in capsys.readouterr().err

    assert main(["scan", str(tmp_path), "--max-files", "0"]) == 2
    assert "--max-files" in capsys.readouterr().err

    # run_audit skips broad paths gracefully without crashing
    steps: list[str] = []
    broad_report = run_audit(
        path=home,
        include_system=False,
        include_ssh=False,
        on_step=steps.append,
    )
    assert any(f.id == "SCAN-SKIPPED-BROAD-PATH" for f in broad_report.findings)
    assert any("Skipping codebase scan" in s for s in steps)
