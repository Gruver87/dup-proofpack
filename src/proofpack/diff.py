"""Diff two ProofPacks — same bytes, different story?"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from proofpack.manifest import load_manifest
from proofpack.paths import find_pack_manifest
from proofpack.sign import verify_signature, verify_witnesses


def diff_packs(a: Path, b: Path) -> dict[str, Any]:
    ma = load_manifest(find_pack_manifest(a))
    mb = load_manifest(find_pack_manifest(b))

    same_content = (
        ma.content_sha256
        and mb.content_sha256
        and ma.content_sha256.lower() == mb.content_sha256.lower()
    )
    same_manifest = (
        ma.manifest_sha256
        and mb.manifest_sha256
        and ma.manifest_sha256.lower() == mb.manifest_sha256.lower()
    )

    claims_a = {(c.key, c.value) for c in ma.claims}
    claims_b = {(c.key, c.value) for c in mb.claims}
    gaps_a = {(g.code, g.detail) for g in ma.gaps}
    gaps_b = {(g.code, g.detail) for g in mb.gaps}

    return {
        "schema": "proofpack.diff.v1",
        "same_content_sha256": bool(same_content),
        "same_manifest_sha256": bool(same_manifest),
        "content_sha256": {"a": ma.content_sha256, "b": mb.content_sha256},
        "manifest_sha256": {"a": ma.manifest_sha256, "b": mb.manifest_sha256},
        "prev_manifest_sha256": {
            "a": ma.prev_manifest_sha256,
            "b": mb.prev_manifest_sha256,
        },
        "status": {"a": ma.status, "b": mb.status},
        "session_closed": {"a": ma.session_closed, "b": mb.session_closed},
        "claims_only_a": sorted([f"{k}={v}" for k, v in claims_a - claims_b]),
        "claims_only_b": sorted([f"{k}={v}" for k, v in claims_b - claims_a]),
        "gaps_only_a": sorted([f"{k}={v}" for k, v in gaps_a - gaps_b]),
        "gaps_only_b": sorted([f"{k}={v}" for k, v in gaps_b - gaps_a]),
        "signature": {
            "a": verify_signature(ma),
            "b": verify_signature(mb),
        },
        "witnesses": {
            "a": verify_witnesses(ma),
            "b": verify_witnesses(mb),
        },
        "note": (
            "Diff of self-reported packs. Same content hash + different claims "
            "means the story changed, not that either story is true."
        ),
        "does_not_prove": [
            "which pack is the 'real' narrative",
            "authorship or authenticity",
        ],
    }
