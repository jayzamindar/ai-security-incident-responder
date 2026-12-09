# syntax=docker/dockerfile:1

FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir . && \
    find /opt/venv -type d -name "__pycache__" -exec rm -rf {} + && \
    find /opt/venv -type f -name "*.pyc" -delete


FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SQLITE_DB_PATH="/app/data/security_ledger.db" \
    AUDIT_LOG_DIR="/app/audit_logs" \
    PROTECTED_ASSETS_PATH="/app/config/protected_assets.json"

WORKDIR /app

RUN groupadd --gid 10001 --system appgroup && \
    useradd --uid 10001 --gid 10001 --system --no-create-home --shell /sbin/nologin appuser && \
    mkdir -p /app/data /app/audit_logs && \
    chown -R 10001:10001 /app/data /app/audit_logs

COPY --from=builder /opt/venv /opt/venv
COPY config ./config
COPY prompts ./prompts
COPY skills ./skills

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"]

CMD ["ai-security-incident-responder", "serve-sse", "--host", "0.0.0.0", "--port", "8080"]
