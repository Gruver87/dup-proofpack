"""Verify a ProofPack against current file bytes."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from proofpack import VERIFY_MISMATCH, VERIFY_MISSING, VERIFY_OK
from proofpack.hashutil import sha256_file
from proofpack.manifest import Manifest, load_manifest
from proofpack.paths import find_pack_manifest


class VerifyError(Exception):
    pass


@dataclass(frozen=True)
class VerifyResult:
    verdict: str
    manifest: Manifest
    pack_manifest: Path
    checked_path: Path | None
    expected_sha256: str | None
    actual_sha256: str | None
    note: str

    @property
    def ok(self) -> bool:
        return self.verdict == VERIFY_OK


def verify_pack(
    pack_or_manifest: Path,
    *,
    content_path: Path | None = None,
) -> VerifyResult:
    try:
        man_path = find_pack_manifest(pack_or_manifest)
    except FileNotFoundError as exc:
        raise VerifyError(str(exc)) from exc

    try:
        manifest = load_manifest(man_path)
    except (OSError, ValueError, TypeError) as exc:
        raise VerifyError(f"cannot load manifest: {exc}") from exc

    expected = manifest.content_sha256
    if not expected:
        return VerifyResult(
            verdict=VERIFY_MISSING,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=None,
            expected_sha256=None,
            actual_sha256=None,
            note="manifest has no content_sha256 (incomplete pack)",
        )

    target = content_path
    if target is None and manifest.source_path:
        target = Path(manifest.source_path)
    if target is None:
        # try embedded file named source_name inside pack dir
        if manifest.source_name:
            emb = man_path.parent / manifest.source_name
            if emb.is_file():
                target = emb

    if target is None or not target.exists():
        return VerifyResult(
            verdict=VERIFY_MISSING,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=target,
            expected_sha256=expected,
            actual_sha256=None,
            note="source file missing — cannot re-hash (pack still records the sealed digest)",
        )

    try:
        actual, _size = sha256_file(target)
    except OSError as exc:
        raise VerifyError(f"cannot read {target}: {exc}") from exc

    if actual.lower() == expected.lower():
        return VerifyResult(
            verdict=VERIFY_OK,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=target,
            expected_sha256=expected,
            actual_sha256=actual,
            note="hash matches sealed digest (content unchanged since seal)",
        )
    return VerifyResult(
        verdict=VERIFY_MISMATCH,
        manifest=manifest,
        pack_manifest=man_path,
        checked_path=target,
        expected_sha256=expected,
        actual_sha256=actual,
        note="hash mismatch — file changed or wrong path",
    )
