"""Verify a ProofPack against the source file on disk."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from proofpack.hashutil import sha256_file
from proofpack.manifest import Manifest, load_manifest


@dataclass(frozen=True)
class VerifyResult:
    verdict: str  # ok | mismatch | missing | refused | incomplete
    manifest: Manifest
    actual_sha256: str | None
    message: str

    @property
    def ok(self) -> bool:
        return self.verdict == "ok"


def _find_manifest(pack: Path) -> Path:
    if pack.is_file() and pack.name == "manifest.json":
        return pack
    if pack.is_dir():
        cand = pack / "manifest.json"
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"manifest.json not found under {pack}")


def verify_pack(
    pack: Path,
    *,
    source: Path | None = None,
) -> VerifyResult:
    pack = Path(pack)
    man_path = _find_manifest(pack)
    manifest = load_manifest(man_path)

    if manifest.status == "refused":
        return VerifyResult(
            verdict="refused",
            manifest=manifest,
            actual_sha256=None,
            message=manifest.refuse_reason or "manifest status=refused",
        )
    if not manifest.content_sha256:
        return VerifyResult(
            verdict="incomplete",
            manifest=manifest,
            actual_sha256=None,
            message="manifest has no content_sha256",
        )

    src = Path(source) if source else (
        Path(manifest.source_path) if manifest.source_path else None
    )
    if src is None or not src.is_file():
        return VerifyResult(
            verdict="missing",
            manifest=manifest,
            actual_sha256=None,
            message=f"source file missing: {src}",
        )

    actual, size = sha256_file(src)
    if actual != manifest.content_sha256:
        return VerifyResult(
            verdict="mismatch",
            manifest=manifest,
            actual_sha256=actual,
            message=(
                f"hash mismatch: expected {manifest.content_sha256}, got {actual}"
            ),
        )
    if manifest.size_bytes is not None and size != int(manifest.size_bytes):
        return VerifyResult(
            verdict="mismatch",
            manifest=manifest,
            actual_sha256=actual,
            message=f"size mismatch: expected {manifest.size_bytes}, got {size}",
        )
    return VerifyResult(
        verdict="ok",
        manifest=manifest,
        actual_sha256=actual,
        message="hash matches sealed content (not authenticity / not human-made)",
    )
