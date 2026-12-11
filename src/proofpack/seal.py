"""Seal a file into a *.proofpack directory (manifest + hash; no embed by default)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from proofpack.hashutil import sha256_file
from proofpack.manifest import (
    Claim,
    Manifest,
    Step,
    parse_claim,
    utc_now_iso,
    write_manifest,
)


class SealError(Exception):
    """Fail-closed seal refusal."""


@dataclass(frozen=True)
class SealResult:
    pack_dir: Path
    manifest_path: Path
    manifest: Manifest

    @property
    def status(self) -> str:
        return self.manifest.status


def _default_pack_dir(source: Path, out: Path | None) -> Path:
    if out is not None:
        return out
    return source.resolve().parent / f"{source.name}.proofpack"


def seal_path(
    source: Path,
    *,
    out: Path | None = None,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
) -> SealResult:
    source = Path(source)
    if not source.exists():
        m = Manifest(
            status="refused",
            refuse_reason=f"path does not exist: {source}",
            source_path=str(source),
            sealed_at=utc_now_iso(),
        )
        raise SealError(m.refuse_reason or "refused")
    if not source.is_file():
        raise SealError(f"refuse: not a file: {source}")

    digest, size = sha256_file(source)
    claim_objs: list[Claim] = []
    for raw in claims or []:
        claim_objs.append(parse_claim(raw))
    step_objs = [Step(text=t, at=utc_now_iso()) for t in (steps or []) if t.strip()]

    status = "sealed"
    if size == 0 and not claim_objs and not step_objs:
        status = "incomplete"

    manifest = Manifest(
        status=status,  # type: ignore[arg-type]
        content_sha256=digest,
        size_bytes=size,
        source_path=str(source.resolve()),
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
    )

    pack_dir = _default_pack_dir(source, Path(out) if out else None)
    man_path = pack_dir / "manifest.json"

    if dry_run:
        return SealResult(pack_dir=pack_dir, manifest_path=man_path, manifest=manifest)

    pack_dir.mkdir(parents=True, exist_ok=True)
    write_manifest(man_path, manifest)
    # pointer file — no content duplication by default
    (pack_dir / "SOURCE.txt").write_text(
        f"{source.resolve()}\nsha256:{digest}\nsize:{size}\n",
        encoding="utf-8",
    )
    return SealResult(pack_dir=pack_dir, manifest_path=man_path, manifest=manifest)
