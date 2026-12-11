"""RFC-6962-style binary Merkle root over file digests (sorted by name)."""

from __future__ import annotations

import hashlib
from proofpack.manifest import FileEntry


def _leaf(digest_hex: str) -> bytes:
    # domain-separated leaf
    return hashlib.sha256(b"\x00" + bytes.fromhex(digest_hex)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root_hex(files: list[FileEntry]) -> str | None:
    if not files:
        return None
    ordered = sorted(files, key=lambda f: f.name)
    level = [_leaf(f.sha256) for f in ordered]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node(level[i], level[i + 1]))
            else:
                # odd leaf promoted
                nxt.append(level[i])
        level = nxt
    return level[0].hex()
