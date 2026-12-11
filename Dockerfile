# DUP ProofPack MCP (stdio) — Glama / local Docker
#
# Builds a minimal image that answers initialize + tools/list with no secrets.
# Seal/write tools need a mounted workspace at runtime.
#
#   docker build -t dup-proofpack-mcp .
#   docker run --rm -i -v "%CD%:/work" -w /work dup-proofpack-mcp

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE CITATION.cff ./
COPY src/ ./src/

RUN pip install --no-cache-dir . \
 && useradd --create-home --uid 10001 mcp

USER mcp
WORKDIR /work

# MCP over stdio (JSON-RPC 2.0, newline-delimited).
ENTRYPOINT ["proofpack", "mcp"]
