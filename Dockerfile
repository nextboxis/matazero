# syntax=docker/dockerfile:1
FROM python:3.11-slim-bookworm

LABEL org.opencontainers.image.title="matazero" \
      org.opencontainers.image.version="2.4.0" \
      org.opencontainers.image.description="Evidence-grade, ethical image intelligence toolkit for OSINT and digital forensics" \
      org.opencontainers.image.url="https://github.com/nextboxis/matazero" \
      org.opencontainers.image.source="https://github.com/nextboxis/matazero" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/home/matauser/.local/bin:${PATH}"

# Install minimal runtime libraries for Pillow and native extensions
RUN apt-get update && apt-get install -y --no-install-recommends \
    libjpeg62-turbo \
    zlib1g \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user for safe forensic execution (keep /app root-owned read-only)
RUN groupadd -g 10001 matauser && \
    useradd -u 10001 -g matauser -s /bin/bash -m matauser && \
    mkdir -p /evidence /home/matauser/.mata /app && \
    chown -R matauser:matauser /evidence /home/matauser

WORKDIR /app

# Install dependencies first for layer caching
COPY requirements.txt pyproject.toml setup.py README.md ./
RUN pip install --no-cache-dir --upgrade pip "setuptools>=77.0.3" wheel && \
    pip install --no-cache-dir -r requirements.txt

# Copy source code and package data as root
COPY imgint/ ./imgint/
COPY matazero/ ./matazero/
COPY mata/ ./mata/
COPY docs/ ./docs/

# Install the matazero package and lock /app read-only
RUN pip install --no-cache-dir . && \
    chown -R root:root /app && \
    chmod -R a-w /app

USER matauser
WORKDIR /evidence

VOLUME ["/evidence"]

ENTRYPOINT ["matazero"]
CMD ["--help"]
