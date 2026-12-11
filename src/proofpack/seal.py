"""Seal a file into a ProofPack directory (manifest + hash only by default)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from proofpack import STATUS_INCOMPLETE, STATUS_REFUSED, STATUS_SEALED
from proofpack.hashutil import sha256_file, sha256_text
from proofpack.manifest import Claim, Manifest, Step, parse_claim, save_manifest, utc_now_iso
from proofpack.paths import default_pack_dir, manifest_path


class SealError(Exception):
    """Fail-closed seal refusal."""


@dataclass(frozen=True)
class SealResult:
    pack_dir: Path
    manifest_path: Path
    manifest: Manifest
    dry_run: bool

    @property
    def status(self) -> str:
        return self.manifest.status


def seal_path(
    source: Path,
    *,
    out: Path | None = None,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
) -> SealResult:
    source = source.expanduser()
    if not source.exists():
        m = Manifest(status=STATUS_REFUSED, source_path=str(source), source_name=source.name)
        raise SealError(f"refuse: path does not exist: {source}") from None
    if not source.is_file():
        raise SealError(f"refuse: only regular files in v0.1 (got {source})")

    try:
        digest, size = sha256_file(source)
    except OSError as exc:
        raise SealError(f"refuse: cannot read {source}: {exc}") from exc

    claim_objs: list[Claim] = []
    for raw in claims or []:
        try:
            claim_objs.append(parse_claim(raw))
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    step_objs = [Step(text=s, at=utc_now_iso()) for s in (steps or []) if s.strip()]

    status = STATUS_SEALED if digest else STATUS_INCOMPLETE
    manifest = Manifest(
        status=status,
        content_sha256=digest,
        size_bytes=size,
        source_path=str(source.resolve()),
        source_name=source.name,
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
    )

    pack = default_pack_dir(source, out=out)
    man = manifest_path(pack)
    if dry_run:
        return SealResult(pack_dir=pack, manifest_path=man, manifest=manifest, dry_run=True)

    pack.mkdir(parents=True, exist_ok=True)
    save_manifest(man, manifest)
    return SealResult(pack_dir=pack, manifest_path=man, manifest=manifest, dry_run=False)


def seal_text(
    text: str,
    *,
    name: str = "stdin.txt",
    out: Path,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
) -> SealResult:
    digest, size = sha256_text(text)
    claim_objs = [parse_claim(c) for c in (claims or [])]
    step_objs = [Step(text=s, at=utc_now_iso()) for s in (steps or []) if s.strip()]
    manifest = Manifest(
        status=STATUS_SEALED,
        content_sha256=digest,
        size_bytes=size,
        source_path=None,
        source_name=name,
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
    )
    man = manifest_path(out)
    if dry_run:
        return SealResult(pack_dir=out, manifest_path=man, manifest=manifest, dry_run=True)
    out.mkdir(parents=True, exist_ok=True)
    # Persist sealed text for later verify without original path
    (out / name).write_text(text, encoding="utf-8")
    save_manifest(man, manifest)
    return SealResult(pack_dir=out, manifest_path=man, manifest=manifest, dry_run=False)
