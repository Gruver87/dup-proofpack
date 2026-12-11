"""Registry inclusion proof — Rekor-inspired, local-only.

Peers (Sigstore Rekor) give offline inclusion proofs against a transparency log.
We do the same for the *local* seal registry: Merkle over event digests +
checkpoint head, so a pack can carry proof it was in *this* machine's registry
without shipping the whole jsonl.

Proves: inclusion in a specific registry checkpoint.
Does not prove: global transparency, Bitcoin time, authorship.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from proofpack.hashutil import sha256_bytes
from proofpack.registry import _iter_rows, default_registry_path, verify_registry

INCLUSION_FILE = "registry_inclusion.json"
SCHEMA = "proofpack.registry_inclusion.v1"


def _leaf(digest_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(digest_hex)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _merkle_root(leaves_hex: list[str]) -> str:
    if not leaves_hex:
        return sha256_bytes(b"proofpack-registry-empty")
    level = [_leaf(h) for h in leaves_hex]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0].hex()


def _inclusion_path(leaves_hex: list[str], index: int) -> list[dict[str, str]]:
    """RFC-6962-ish sibling path (direction + hash)."""
    if not leaves_hex or index < 0 or index >= len(leaves_hex):
        return []
    level = [_leaf(h) for h in leaves_hex]
    idx = index
    path: list[dict[str, str]] = []
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                left, right = level[i], level[i + 1]
                if idx == i:
                    path.append({"side": "right", "hash": right.hex()})
                elif idx == i + 1:
                    path.append({"side": "left", "hash": left.hex()})
                nxt.append(_node(left, right))
            else:
                nxt.append(level[i])
        idx //= 2
        level = nxt
    return path


def verify_inclusion_path(
    leaf_hex: str, index: int, tree_size: int, path: list[dict[str, str]], root_hex: str
) -> bool:
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    cur = _leaf(leaf_hex)
    idx = index
    size = tree_size
    for step in path:
        sib = bytes.fromhex(step["hash"])
        side = step.get("side")
        if side == "right":
            cur = _node(cur, sib)
        elif side == "left":
            cur = _node(sib, cur)
        else:
            return False
        idx //= 2
        size = (size + 1) // 2
    return cur.hex() == root_hex.lower()


@dataclass
class RegistryInclusion:
    schema: str = SCHEMA
    event_sha256: str = ""
    content_sha256: str = ""
    manifest_sha256: str = ""
    leaf_index: int = -1
    tree_size: int = 0
    merkle_root: str = ""
    head_sha256: str = ""
    path: list[dict[str, str]] = field(default_factory=list)
    registry_ok: bool = False
    note: str = (
        "Inclusion in local seal registry Merkle checkpoint. "
        "Machine-local transparency — not Rekor/Sigstore public log, not authorship."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_inclusion_for_event(
    event_sha256: str,
    *,
    path: Path | None = None,
) -> RegistryInclusion | None:
    reg = path or default_registry_path()
    chain = verify_registry(path=reg)
    if not chain.get("ok"):
        return None
    rows = _iter_rows(reg)
    leaves = [str(r.get("event_sha256") or "") for r in rows]
    leaves = [h for h in leaves if len(h) == 64]
    try:
        index = next(i for i, h in enumerate(leaves) if h.lower() == event_sha256.lower())
    except StopIteration:
        return None
    row = rows[index]
    root = _merkle_root(leaves)
    proof_path = _inclusion_path(leaves, index)
    return RegistryInclusion(
        event_sha256=event_sha256.lower(),
        content_sha256=str(row.get("content_sha256") or ""),
        manifest_sha256=str(row.get("manifest_sha256") or ""),
        leaf_index=index,
        tree_size=len(leaves),
        merkle_root=root,
        head_sha256=str(chain.get("head_sha256") or leaves[-1]),
        path=proof_path,
        registry_ok=True,
    )


def save_inclusion(pack_dir: Path, inclusion: RegistryInclusion) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    p = pack_dir / INCLUSION_FILE
    p.write_text(json.dumps(inclusion.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return p


def load_inclusion(pack_dir: Path) -> dict[str, Any] | None:
    p = pack_dir / INCLUSION_FILE
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def verify_pack_inclusion(pack_dir: Path) -> dict[str, Any]:
    data = load_inclusion(pack_dir)
    if data is None:
        return {
            "ok": False,
            "status": "unavailable",
            "error": "registry_inclusion.json missing",
        }
    leaf = str(data.get("event_sha256") or "")
    try:
        # leaf_index may be 0 — do not use `or -1` (0 is falsy)
        leaf_index = data.get("leaf_index")
        tree_size = data.get("tree_size")
        if leaf_index is None or tree_size is None:
            return {"ok": False, "status": "contradicted", "error": "missing leaf_index/tree_size"}
        ok = verify_inclusion_path(
            leaf,
            int(leaf_index),
            int(tree_size),
            list(data.get("path") or []),
            str(data.get("merkle_root") or ""),
        )
    except (ValueError, TypeError, KeyError) as exc:
        return {"ok": False, "status": "contradicted", "error": str(exc)}
    if not ok:
        return {
            "ok": False,
            "status": "contradicted",
            "error": "inclusion path does not recompute to merkle_root",
            "event_sha256": leaf,
        }
    return {
        "ok": True,
        "status": "satisfied",
        "event_sha256": leaf,
        "merkle_root": data.get("merkle_root"),
        "tree_size": data.get("tree_size"),
        "head_sha256": data.get("head_sha256"),
        "note": "offline inclusion check against embedded path — does not re-query registry file",
    }
