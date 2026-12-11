"""Chunked SHA-256 for files and bytes."""

from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, *, chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    """Return (hex digest, size_bytes). Raises OSError on IO failure."""
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def sha256_text(text: str) -> tuple[str, int]:
    raw = text.encode("utf-8")
    return sha256_bytes(raw), len(raw)


def sha256_paths(paths: list[Path], *, chunk_size: int = 1024 * 1024) -> list[tuple[str, str, int]]:
    """Return list of (name, sha256, size_bytes) for each path."""
    out: list[tuple[str, str, int]] = []
    for p in paths:
        digest, size = sha256_file(p, chunk_size=chunk_size)
        out.append((p.name, digest, size))
    return out
