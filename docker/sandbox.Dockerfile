# SecureFix validation sandbox.
# Build: docker build -t securefix-sandbox:latest -f docker/sandbox.Dockerfile docker
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "ruff>=0.5" "pytest>=8.0"

ENV HOME=/tmp
WORKDIR /work
