---
hide:
  - toc
---

<section class="pm-hero">
  <svg class="pm-hero__rings" viewBox="0 0 240 240" fill="none" aria-hidden="true">
    <circle cx="150" cy="90" r="52" stroke="rgba(251, 191, 36, 0.32)" stroke-width="1.5"/>
    <circle cx="166" cy="102" r="82" stroke="rgba(226, 232, 240, 0.22)" stroke-width="1.5"/>
    <circle cx="138" cy="78" r="110" stroke="rgba(226, 232, 240, 0.12)" stroke-width="1.5"/>
  </svg>
  <div class="pm-hero__eyebrow">
    <span class="pm-hero__eyebrow-line" aria-hidden="true"></span>
    <span>Python and Node.js CLI version 0.1.0</span>
  </div>
  <h1 class="pm-hero__title">Post-Quantum Check for Hybrid ML-KEM, ML-DSA, and AES-256-GCM</h1>
  <p class="pm-hero__lead">A zero-dependency readiness auditor, CycloneDX 1.6 CBOM generator, and SARIF 2.1.0 scanner for migrating systems, TLS endpoints, SSH infrastructure, and repositories to NIST FIPS 203, FIPS 204, and FIPS 197. Defaults to hybrid <code>X25519MLKEM768</code> and <code>mlkem768x25519-sha256</code> with opt-in strict NSA CNSA 2.0 enforcement.</p>
  <div class="pm-hero__actions">
    <a class="pm-btn-primary" href="quickstart/">Get started</a>
    <a class="pm-btn-secondary" href="hybrid-transition/">Hybrid transition guide</a>
  </div>
  <svg class="pm-hero__chevron" viewBox="0 0 1200 18" preserveAspectRatio="none" aria-hidden="true">
    <defs>
      <pattern id="pm-chevron-pattern" width="36" height="18" patternUnits="userSpaceOnUse">
        <path d="M0 18 L18 4 L36 18" fill="none" stroke="rgba(251, 191, 36, 0.32)" stroke-width="1.5"/>
      </pattern>
    </defs>
    <rect width="1200" height="18" fill="url(#pm-chevron-pattern)"/>
  </svg>
</section>

<div class="pm-badges">
  <a href="https://pypi.org/project/post-quantum-check/"><img src="https://img.shields.io/pypi/v/post-quantum-check.svg" alt="PyPI version"></a>
  <a href="https://www.npmjs.com/package/post-quantum-check"><img src="https://img.shields.io/npm/v/post-quantum-check.svg" alt="npm version"></a>
  <a href="https://pypi.org/project/post-quantum-check/"><img src="https://img.shields.io/pypi/pyversions/post-quantum-check.svg" alt="Python versions"></a>
  <a href="https://github.com/wkambale/post-quantum-check/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License"></a>
  <a href="https://github.com/wkambale/post-quantum-check/actions/workflows/ci.yml"><img src="https://github.com/wkambale/post-quantum-check/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</div>

## Audit every cryptographic layer

Post-Quantum Check inspects developer runtimes, live network handshakes, SSH infrastructure, and static repositories behind one consistent policy engine and report schema.

<div class="pm-card-grid">
  <article class="pm-card">
    <p class="pm-card__eyebrow">Local runtimes</p>
    <div class="pm-card__body">
      <h3 class="pm-card__title">System and toolchain audit</h3>
      <p class="pm-card__text">Verify OpenSSL 3.5+, OpenSSH 10.0+, Python 3.12+, Node.js 24.7+/26, and Go 1.24+ for native ML-KEM and ML-DSA support.</p>
      <a class="pm-card__link" href="quickstart/">Explore system checks</a>
    </div>
  </article>
  <article class="pm-card">
    <p class="pm-card__eyebrow">Transport security</p>
    <div class="pm-card__body">
      <h3 class="pm-card__title">Live TLS and reverse proxies</h3>
      <p class="pm-card__text">Probe endpoints for TLS 1.3, hybrid X25519MLKEM768 or SecP384r1MLKEM1024, and TLS_AES_256_GCM_SHA384 across Nginx, Caddy, Envoy, and HAProxy.</p>
      <a class="pm-card__link" href="tls-and-proxies/">Explore TLS auditing</a>
    </div>
  </article>
  <article class="pm-card">
    <p class="pm-card__eyebrow">Cross-OS SSH</p>
    <div class="pm-card__body">
      <h3 class="pm-card__title">SSH keys, configs, and KEX</h3>
      <p class="pm-card__text">Audit local keys and RFC 4253 remote KEXINIT offers, and generate hybrid mldsa44-ed25519 or ed25519 key plans safely across macOS, Linux, and Windows.</p>
      <a class="pm-card__link" href="ssh-all-os/">Explore SSH guides</a>
    </div>
  </article>
  <article class="pm-card">
    <p class="pm-card__eyebrow">Static analysis</p>
    <div class="pm-card__body">
      <h3 class="pm-card__title">Codebase CBOM and SARIF</h3>
      <p class="pm-card__text">Scan source files, reverse-proxy configs, Dockerfiles, and dependency manifests to export CycloneDX 1.6 CBOM and SARIF 2.1.0 for CI/CD gating.</p>
      <a class="pm-card__link" href="codebase-cbom/">Explore CBOM scanning</a>
    </div>
  </article>
</div>

<div class="pm-band pm-band--sand" markdown="1">

<div class="pm-band__eyebrow">
  <span class="pm-band__eyebrow-line" aria-hidden="true"></span>
  <span>Quickstart</span>
</div>

## Run your first post-quantum audit in seconds

Choose your preferred runtime with zero required third-party dependencies:

=== "Python (PyPI)"

    ```bash
    pip install post-quantum-check
    post-quantum-check audit . --hosts api.example.com --format terminal
    ```

=== "Node.js (npm)"

    ```bash
    npx post-quantum-check audit . --hosts api.example.com --format terminal
    ```

=== "Docker (GHCR)"

    ```bash
    docker run --rm -v "$PWD:/workspace:ro" \
      ghcr.io/wkambale/post-quantum-check:0.1.0 scan /workspace --format markdown
    ```

=== "GitHub Action"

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

</div>

<div class="pm-spotlight-grid">
  <div class="pm-spotlight pm-spotlight--accent">
    <h3>Hybrid by default, CNSA 2.0 on demand</h3>
    <p>Prioritize immediate harvest-now, decrypt-later protection with hybrid <code>X25519MLKEM768</code> and <code>mlkem768x25519-sha256</code> alongside <code>ML-DSA-65/87</code> and <code>AES-256-GCM</code>, or pass <code>--profile cnsa2</code> for strict NSA CNSA 2.0 milestones.</p>
  </div>
  <div class="pm-spotlight pm-spotlight--brand">
    <h3>Zero dependencies and strict secret safety</h3>
    <p>Both the Python 3.12+ package and the Node.js 22+ TypeScript CLI ship with zero runtime dependencies, read-only audit defaults, dry-run SSH key generation, and automatic PEM and metadata redaction across all five report formats.</p>
  </div>
</div>

<div class="pm-band pm-band--mist" markdown="1">

<div class="pm-band__eyebrow">
  <span class="pm-band__eyebrow-line" aria-hidden="true"></span>
  <span>Documentation directory</span>
</div>

## Explore the guides

<ul class="pm-directory">
  <li><a href="quickstart/">Quickstart guide</a></li>
  <li><a href="hybrid-transition/">Hybrid transition guide</a></li>
  <li><a href="ssh-all-os/">SSH across macOS, Linux, and Windows</a></li>
  <li><a href="tls-and-proxies/">TLS and reverse proxies</a></li>
  <li><a href="codebase-cbom/">Codebase and CBOM scanning</a></li>
  <li><a href="ci-cd/">CI/CD and SARIF gating</a></li>
  <li><a href="cli/">Command line interface</a></li>
  <li><a href="cnsa-2-reference/">NSA CNSA 2.0 reference</a></li>
  <li><a href="changelog/">Changelog</a></li>
  <li><a href="contributing/">Contributing guide</a></li>
</ul>

</div>
