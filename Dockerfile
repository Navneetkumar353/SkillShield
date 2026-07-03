# syntax=docker/dockerfile:1.7
# Phase 1: Build dependency environment
FROM python:3.12.7-slim AS builder

# Install uv binary from official image (pinned to local version 0.11.22)
COPY --from=ghcr.io/astral-sh/uv:0.11.22 /uv /uvx /bin/

# Set working directory
WORKDIR /app

# Enable bytecode compilation and copy link mode for BuildKit caches
ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy

# Install python dependencies using lockfile
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

# Phase 2: Lightweight runtime image
FROM python:3.12.7-slim

# Set working directory
WORKDIR /app

# Copy uv virtual environment only (uv is excluded from runtime stage)
COPY --from=builder /app/.venv /app/.venv

# Make the virtual environment active by default
ENV PATH="/app/.venv/bin:$PATH"

# Copy source and config (root-owned, read-only to appuser)
COPY app/ ./app/
COPY .streamlit/config.toml ./.streamlit/config.toml

# Copy only the exact active default policy file
COPY data/policies/default_enterprise_policy.yaml /app/data/policies/default_enterprise_policy.yaml

# Copy only the exact demo fixtures required by the UI
COPY data/demo_fixtures/code_reviewer_v1/ /app/data/demo_fixtures/code_reviewer_v1/
COPY data/demo_fixtures/code_reviewer_v2/ /app/data/demo_fixtures/code_reviewer_v2/
COPY data/demo_fixtures/demo_code_reviewer_v1.zip /app/data/demo_fixtures/demo_code_reviewer_v1.zip
COPY data/demo_fixtures/demo_code_reviewer_v2.zip /app/data/demo_fixtures/demo_code_reviewer_v2.zip
COPY data/demo_fixtures/empty.zip /app/data/demo_fixtures/empty.zip
COPY data/demo_fixtures/malformed.zip /app/data/demo_fixtures/malformed.zip

# Copy only the whitelisted sample skills required for the Quick Demo whitelist
COPY data/sample_skills/python_expert/ /app/data/sample_skills/python_expert/
COPY data/sample_skills/safe_code_reviewer/ /app/data/sample_skills/safe_code_reviewer/
COPY data/sample_skills/read_only_database_skill/ /app/data/sample_skills/read_only_database_skill/
COPY data/sample_skills/malicious_utility/ /app/data/sample_skills/malicious_utility/
COPY data/sample_skills/destructive_database_skill/ /app/data/sample_skills/destructive_database_skill/
COPY data/sample_skills/unsafe_code_reviewer/ /app/data/sample_skills/unsafe_code_reviewer/

# Copy only allowlisted aggregate trust and attestation files required by the Evaluation & Trust page
COPY data/evaluation/routing_calibration_task1c_v3.json /app/data/evaluation/routing_calibration_task1c_v3.json
COPY data/evaluation/routing_held_out_task1d.json /app/data/evaluation/routing_held_out_task1d.json
COPY data/evaluation/routing_held_out_task1d_attestation.json /app/data/evaluation/routing_held_out_task1d_attestation.json

# Streamlit production environment settings
ENV STREAMLIT_SERVER_FILE_WATCHER_TYPE="none"
ENV STREAMLIT_BROWSER_GATHER_USAGE_STATS="false"

# Python environment hardening
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Home and Cache directory configurations for read-only sandboxes
ENV HOME="/tmp"
ENV XDG_CACHE_HOME="/tmp/.cache"

# Temporary directory configuration for safe Cloud Run writes
ENV SKILLSHIELD_TEMP_DIR="/tmp/skillshield"

# Create a non-root group and user for security compliance
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -m -s /bin/bash appuser

# Pre-create the temp directory and chown it to appuser so it is writable by them
RUN mkdir -p /tmp/skillshield && chown -R appuser:appgroup /tmp/skillshield

# Switch to non-root user
USER appuser

# Expose Streamlit documentation port
EXPOSE 8080

# Run Streamlit headlessly, mapping the port dynamically to PORT environment variable
# The exec form ensures Streamlit handles SIGTERM directly
CMD ["sh", "-c", "exec streamlit run app/ui/Home_and_Scan.py --server.address=0.0.0.0 --server.port=${PORT:-8080} --server.headless=true"]
