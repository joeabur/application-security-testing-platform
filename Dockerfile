# syntax=docker/dockerfile:1

# Base image pinned by digest (python:3.12-slim, resolved 2026-12-26).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

RUN pip install --no-cache-dir uv==0.13.10

WORKDIR /app

# Install the exact locked dependency set first for layer caching.
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser

USER appuser

EXPOSE 8080
STOPSIGNAL SIGTERM

# Default command runs the allowlisting egress proxy. The API and worker use
# the same image with a different command.
CMD ["python", "-m", "appsec_platform.proxy", "--allowlist", "/config/allowlist.yaml"]
