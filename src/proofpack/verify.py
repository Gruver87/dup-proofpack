"""Verify a ProofPack against current file bytes + honesty ladder."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from proofpack import VERIFY_MISMATCH, VERIFY_MISSING, VERIFY_OK
from proofpack.hashutil import sha256_file
from proofpack.journal import append_event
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
    file_verdicts: tuple[tuple[str, str], ...] = ()

    @property
    def ok(self) -> bool:
        return self.verdict == VERIFY_OK


def _resolve_content(manifest: Manifest, man_path: Path, content_path: Path | None) -> Path | None:
    if content_path is not None:
        return content_path
    if manifest.source_path:
        p = Path(manifest.source_path)
        if p.is_file():
            return p
    if manifest.source_name:
        emb = man_path.parent / manifest.source_name
        if emb.is_file():
            return emb
    return None


def verify_pack(
    pack_or_manifest: Path,
    *,
    content_path: Path | None = None,
    journal: bool = True,
) -> VerifyResult:
    try:
        man_path = find_pack_manifest(pack_or_manifest)
    except FileNotFoundError as exc:
        raise VerifyError(str(exc)) from exc

    try:
        manifest = load_manifest(man_path)
    except (OSError, ValueError, TypeError) as exc:
        raise VerifyError(f"cannot load manifest: {exc}") from exc

    pack_dir = man_path.parent
    file_verdicts: list[tuple[str, str]] = []

    # Multi-file packs: check every files[] entry against embed or sibling paths
    if len(manifest.files) > 1:
        any_missing = False
        any_mismatch = False
        for entry in manifest.files:
            cand = pack_dir / entry.name
            if not cand.is_file() and manifest.source_path:
                sibling = Path(manifest.source_path).parent / entry.name
                if sibling.is_file():
                    cand = sibling
            if not cand.is_file():
                file_verdicts.append((entry.name, VERIFY_MISSING))
                any_missing = True
                continue
            try:
                actual, _ = sha256_file(cand)
            except OSError:
                file_verdicts.append((entry.name, VERIFY_MISSING))
                any_missing = True
                continue
            if actual.lower() != entry.sha256.lower():
                file_verdicts.append((entry.name, VERIFY_MISMATCH))
                any_mismatch = True
            else:
                file_verdicts.append((entry.name, VERIFY_OK))

        if any_mismatch:
            verdict = VERIFY_MISMATCH
            note = "one or more batch files mismatch"
        elif any_missing and not any(v == VERIFY_OK for _, v in file_verdicts):
            verdict = VERIFY_MISSING
            note = "batch content missing — cannot re-hash"
        elif any_missing:
            verdict = VERIFY_MISSING
            note = "some batch files missing; others matched"
        else:
            verdict = VERIFY_OK
            note = "all batch file hashes match"

        result = VerifyResult(
            verdict=verdict,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=pack_dir,
            expected_sha256=manifest.content_sha256,
            actual_sha256=None,
            note=note,
            file_verdicts=tuple(file_verdicts),
        )
        if journal:
            append_event(
                {
                    "action": "verify",
                    "verdict": result.verdict,
                    "pack": str(pack_dir),
                    "ok": result.ok,
                }
            )
        return result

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

    target = _resolve_content(manifest, man_path, content_path)
    if target is None or not target.exists():
        result = VerifyResult(
            verdict=VERIFY_MISSING,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=target,
            expected_sha256=expected,
            actual_sha256=None,
            note="source file missing — cannot re-hash (pack still records the sealed digest)",
        )
        if journal:
            append_event(
                {
                    "action": "verify",
                    "verdict": result.verdict,
                    "pack": str(pack_dir),
                    "ok": False,
                }
            )
        return result

    try:
        actual, _size = sha256_file(target)
    except OSError as exc:
        raise VerifyError(f"cannot read {target}: {exc}") from exc

    if actual.lower() == expected.lower():
        result = VerifyResult(
            verdict=VERIFY_OK,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=target,
            expected_sha256=expected,
            actual_sha256=actual,
            note="hash matches sealed digest (content unchanged since seal)",
            file_verdicts=((target.name, VERIFY_OK),),
        )
    else:
        result = VerifyResult(
            verdict=VERIFY_MISMATCH,
            manifest=manifest,
            pack_manifest=man_path,
            checked_path=target,
            expected_sha256=expected,
            actual_sha256=actual,
            note="hash mismatch — file changed or wrong path",
            file_verdicts=((target.name, VERIFY_MISMATCH),),
        )

    if journal:
        append_event(
            {
                "action": "verify",
                "verdict": result.verdict,
                "pack": str(pack_dir),
                "ok": result.ok,
            }
        )
    return result
