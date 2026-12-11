"""Pack lineage audit — walk prev_manifest_sha256 without inventing a complete history.

Operator seals may chain via --prev. This module verifies the chain is findable
and hash-consistent. Broken/missing hops → triad contradicted/unavailable.
Never claims authorship or global completeness of the graph.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from proofpack.evidence import CONTRADICTED, SATISFIED, UNAVAILABLE
from proofpack.manifest import load_manifest
from proofpack.paths import find_pack_manifest


class LineageError(Exception):
    pass


def _index_manifests(roots: list[Path]) -> dict[str, Path]:
    """Map manifest_sha256 → pack dir for manifests found under roots."""
    index: dict[str, Path] = {}
    for root in roots:
        if not root.exists():
            continue
        if root.is_file() and root.name == "manifest.json":
            try:
                m = load_manifest(root)
            except (OSError, ValueError, TypeError):
                continue
            if m.manifest_sha256:
                index[m.manifest_sha256.lower()] = root.parent
            continue
        # directory: look for */manifest.json and *.proofpack/manifest.json
        patterns = ("**/manifest.json",)
        for pat in patterns:
            for man in root.glob(pat):
                if not man.is_file():
                    continue
                try:
                    m = load_manifest(man)
                except (OSError, ValueError, TypeError):
                    continue
                if m.manifest_sha256:
                    index[m.manifest_sha256.lower()] = man.parent
    return index


def audit_lineage(
    pack: Path,
    *,
    search_roots: list[Path] | None = None,
    max_depth: int = 64,
) -> dict[str, Any]:
    """Walk prev_manifest_sha256 chain; report hops and triad-friendly status."""
    try:
        man_path = find_pack_manifest(pack)
    except FileNotFoundError as exc:
        raise LineageError(str(exc)) from exc

    pack_dir = man_path.parent
    manifest = load_manifest(man_path)
    tip_hash = (manifest.manifest_sha256 or "").lower()

    roots = list(search_roots or [])
    # Always search pack parent and pack itself
    roots.extend([pack_dir, pack_dir.parent])
    # de-dupe while preserving order
    seen_roots: list[Path] = []
    for r in roots:
        rp = r.resolve() if r.exists() else r
        if rp not in seen_roots:
            seen_roots.append(rp)
    index = _index_manifests(seen_roots)

    hops: list[dict[str, Any]] = []
    visited: set[str] = set()
    current = manifest
    current_dir = pack_dir
    depth = 0
    broken = False
    cycle = False
    missing_prev = False

    while depth < max_depth:
        mh = (current.manifest_sha256 or "").lower()
        if mh and mh in visited:
            cycle = True
            hops.append(
                {
                    "depth": depth,
                    "pack": str(current_dir),
                    "manifest_sha256": mh,
                    "status": "cycle",
                    "detail": "lineage cycle detected",
                }
            )
            broken = True
            break
        if mh:
            visited.add(mh)

        prev = (current.prev_manifest_sha256 or "").strip().lower()
        if not prev:
            hops.append(
                {
                    "depth": depth,
                    "pack": str(current_dir),
                    "manifest_sha256": mh or None,
                    "status": "root",
                    "detail": "no prev_manifest_sha256 — lineage root (or unchained seal)",
                }
            )
            break

        hops.append(
            {
                "depth": depth,
                "pack": str(current_dir),
                "manifest_sha256": mh or None,
                "prev_manifest_sha256": prev,
                "status": "link",
                "detail": "points to previous manifest",
            }
        )

        next_dir = index.get(prev)
        if next_dir is None:
            missing_prev = True
            broken = True
            hops.append(
                {
                    "depth": depth + 1,
                    "manifest_sha256": prev,
                    "status": "missing",
                    "detail": (
                        "prev_manifest_sha256 not found under search roots — "
                        "chain broken or prior pack not in index"
                    ),
                }
            )
            break

        next_man_path = next_dir / "manifest.json"
        try:
            nxt = load_manifest(next_man_path)
        except (OSError, ValueError, TypeError) as exc:
            broken = True
            hops.append(
                {
                    "depth": depth + 1,
                    "pack": str(next_dir),
                    "status": "unreadable",
                    "detail": f"cannot load prior manifest: {exc}",
                }
            )
            break

        actual = (nxt.manifest_sha256 or "").lower()
        if actual and actual != prev:
            broken = True
            hops.append(
                {
                    "depth": depth + 1,
                    "pack": str(next_dir),
                    "status": "hash_mismatch",
                    "detail": (
                        f"indexed pack manifest_sha256={actual} != expected prev={prev}"
                    ),
                }
            )
            break

        current = nxt
        current_dir = next_dir
        depth += 1
    else:
        broken = True
        hops.append(
            {
                "depth": depth,
                "status": "max_depth",
                "detail": f"stopped at max_depth={max_depth}",
            }
        )

    if broken or cycle or missing_prev:
        status = CONTRADICTED
        detail = "lineage chain broken, cyclic, or prior pack missing under search roots"
    elif len(hops) == 1 and hops[0].get("status") == "root":
        # Single unchained pack — lineage rail unavailable (not a failure of bytes)
        status = UNAVAILABLE
        detail = "no --prev lineage on this pack (unchained seal)"
    else:
        status = SATISFIED
        detail = f"lineage walk ok hops={len(hops)} (local index only — not global completeness)"

    return {
        "schema": "proofpack.lineage_audit.v1",
        "tip_pack": str(pack_dir),
        "tip_manifest_sha256": tip_hash or None,
        "hop_count": len(hops),
        "hops": hops,
        "broken": broken,
        "cycle": cycle,
        "missing_prev": missing_prev,
        "search_roots": [str(r) for r in seen_roots],
        "rail": {"status": status, "detail": detail},
        "note": (
            "Lineage audit is local filesystem index only. "
            "Missing prior pack != authorship proof. Satisfied != complete history of the world."
        ),
    }


def format_lineage_text(audit: dict[str, Any]) -> str:
    rail = audit.get("rail") or {}
    lines = [
        "=" * 64,
        f"LINEAGE AUDIT  schema={audit.get('schema')}",
        f"tip={audit.get('tip_pack')}",
        f"rail={rail.get('status')}: {rail.get('detail')}",
        f"hops={audit.get('hop_count')} broken={audit.get('broken')} cycle={audit.get('cycle')}",
    ]
    for h in audit.get("hops") or []:
        lines.append(
            f"  [{h.get('status')}] depth={h.get('depth')} "
            f"{h.get('manifest_sha256') or ''} — {h.get('detail')}"
        )
    lines.append(str(audit.get("note") or ""))
    lines.append("=" * 64)
    return "\n".join(lines)
