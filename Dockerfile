# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY post_quantum_check ./post_quantum_check

RUN pip install --no-cache-dir --upgrade pip build \
    && python -m build --wheel --outdir /wheels


FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="Post-Quantum Check" \
      org.opencontainers.image.description="Post-quantum cryptography readiness auditor, CBOM generator, and hybrid migration toolkit for ML-KEM, ML-DSA, AES-256-GCM, and X25519MLKEM768" \
      org.opencontainers.image.source="https://github.com/wkambale/post-quantum-check" \
      org.opencontainers.image.url="https://wkambale.github.io/post-quantum-check/" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NO_COLOR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin pqc

COPY --from=builder /wheels/*.whl /tmp/wheels/
RUN pip install --no-cache-dir --no-deps /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels

USER pqc
WORKDIR /workspace

ENTRYPOINT ["post-quantum-check"]
CMD ["--help"]
