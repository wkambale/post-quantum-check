# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY pqc_check ./pqc_check

RUN pip install --no-cache-dir --upgrade pip build \
    && python -m build --wheel --outdir /wheels


FROM python:3.12-slim AS runtime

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

ENTRYPOINT ["pqc-check"]
CMD ["--help"]
