# ── Build stage ──────────────────────────────────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build dependencies
RUN pip install --no-cache-dir hatchling

COPY pyproject.toml .
COPY README.md .
COPY code_guardian/ ./code_guardian/

RUN pip install --no-cache-dir --target=/build/deps .


# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM python:3.11-slim

# Install system dependencies:
# - git: required for cloning repositories
# - graphviz: required for rendering dependency graphs
# - curl, wget: required for Trivy installer
# - ca-certificates: required for HTTPS
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    graphviz \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy — we pin the install script approach for reproducibility.
# The Trivy binary is bundled into the image so users don't need it installed locally.
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin

# Copy installed Python packages from builder
COPY --from=builder /build/deps /usr/local/lib/python3.11/site-packages

# Copy application source
COPY code_guardian/ /app/code_guardian/

WORKDIR /app

# Output directory — mount a volume here to persist results
RUN mkdir -p /output

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

ENTRYPOINT ["python", "-m", "code_guardian.cli"]
CMD ["--help"]
