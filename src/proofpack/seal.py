"""Seal file(s) into a ProofPack directory (manifest + hash; optional embed/sign)."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from proofpack import STATUS_INCOMPLETE, STATUS_SEALED
from proofpack.hashutil import sha256_file, sha256_text
from proofpack.journal import append_event
from proofpack.manifest import (
    Claim,
    FileEntry,
    Manifest,
    Step,
    finalize_manifest,
    parse_claim,
    save_manifest,
    utc_now_iso,
)
from proofpack.packio import export_zip
from proofpack.paths import default_pack_dir, manifest_path
from proofpack.presets import apply_preset
from proofpack.sign import SignError, sign_manifest


class SealError(Exception):
    """Fail-closed seal refusal."""


@dataclass(frozen=True)
class SealResult:
    pack_dir: Path
    manifest_path: Path
    manifest: Manifest
    dry_run: bool
    zip_path: Path | None = None

    @property
    def status(self) -> str:
        return self.manifest.status


def _parse_claims(claims: list[str] | None) -> list[Claim]:
    out: list[Claim] = []
    for raw in claims or []:
        try:
            out.append(parse_claim(raw))
        except ValueError as exc:
            raise SealError(str(exc)) from exc
    return out


def _finish(
    manifest: Manifest,
    pack: Path,
    *,
    dry_run: bool,
    sign: bool,
    make_zip: bool,
    journal: bool,
) -> SealResult:
    finalize_manifest(manifest)
    if sign:
        try:
            sign_manifest(manifest)
        except SignError as exc:
            raise SealError(str(exc)) from exc

    man = manifest_path(pack)
    if dry_run:
        return SealResult(pack_dir=pack, manifest_path=man, manifest=manifest, dry_run=True)

    pack.mkdir(parents=True, exist_ok=True)
    save_manifest(man, manifest)
    zip_path = None
    if make_zip:
        zip_path = export_zip(pack)

    if journal:
        append_event(
            {
                "action": "seal",
                "status": manifest.status,
                "pack_dir": str(pack),
                "content_sha256": manifest.content_sha256,
                "manifest_sha256": manifest.manifest_sha256,
                "signed": bool(manifest.signature),
                "embedded": manifest.embedded,
            }
        )
    return SealResult(
        pack_dir=pack,
        manifest_path=man,
        manifest=manifest,
        dry_run=False,
        zip_path=zip_path,
    )


def seal_path(
    source: Path,
    *,
    out: Path | None = None,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
    embed: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
) -> SealResult:
    source = source.expanduser()
    if not source.exists():
        raise SealError(f"refuse: path does not exist: {source}")
    if not source.is_file():
        raise SealError(f"refuse: only regular files here (got {source}); use seal_paths for batch")

    if preset:
        try:
            claims, steps = apply_preset(preset, claims=claims, steps=steps)
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    try:
        digest, size = sha256_file(source)
    except OSError as exc:
        raise SealError(f"refuse: cannot read {source}: {exc}") from exc

    claim_objs = _parse_claims(claims)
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
        embedded=embed,
        files=[FileEntry(name=source.name, sha256=digest, size_bytes=size)],
    )

    pack = default_pack_dir(source, out=out)
    if dry_run:
        return _finish(manifest, pack, dry_run=True, sign=sign, make_zip=False, journal=False)

    pack.mkdir(parents=True, exist_ok=True)
    if embed:
        dest = pack / source.name
        if dest.resolve() != source.resolve():
            shutil.copy2(source, dest)
        manifest.embedded = True

    return _finish(
        manifest,
        pack,
        dry_run=False,
        sign=sign,
        make_zip=make_zip,
        journal=journal,
    )


def seal_paths(
    sources: list[Path],
    *,
    out: Path,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
    embed: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
) -> SealResult:
    if not sources:
        raise SealError("refuse: no files to seal")
    resolved: list[Path] = []
    for s in sources:
        p = s.expanduser()
        if not p.is_file():
            raise SealError(f"refuse: not a file: {p}")
        resolved.append(p)

    if preset:
        try:
            claims, steps = apply_preset(preset, claims=claims, steps=steps)
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    entries: list[FileEntry] = []
    for p in resolved:
        try:
            digest, size = sha256_file(p)
        except OSError as exc:
            raise SealError(f"refuse: cannot read {p}: {exc}") from exc
        entries.append(FileEntry(name=p.name, sha256=digest, size_bytes=size))

    # Primary digest = first file (compat); files[] holds the full set
    primary = entries[0]
    claim_objs = _parse_claims(claims)
    step_objs = [Step(text=s, at=utc_now_iso()) for s in (steps or []) if s.strip()]
    claim_objs.append(Claim(key="batch_count", value=str(len(entries)), kind="claim"))

    manifest = Manifest(
        status=STATUS_SEALED,
        content_sha256=primary.sha256,
        size_bytes=sum(e.size_bytes for e in entries),
        source_path=str(resolved[0].resolve()),
        source_name=primary.name,
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
        embedded=embed,
        files=entries,
    )

    if dry_run:
        return _finish(manifest, out, dry_run=True, sign=sign, make_zip=False, journal=False)

    out.mkdir(parents=True, exist_ok=True)
    if embed:
        for p in resolved:
            dest = out / p.name
            if dest.exists() and dest.resolve() != p.resolve():
                raise SealError(f"refuse: embed name collision: {p.name}")
            if dest.resolve() != p.resolve():
                shutil.copy2(p, dest)

    return _finish(
        manifest,
        out,
        dry_run=False,
        sign=sign,
        make_zip=make_zip,
        journal=journal,
    )


def seal_directory(
    directory: Path,
    *,
    out: Path | None = None,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
    embed: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
    pattern: str = "*",
) -> SealResult:
    directory = directory.expanduser()
    if not directory.is_dir():
        raise SealError(f"refuse: not a directory: {directory}")
    files = sorted(p for p in directory.glob(pattern) if p.is_file())
    if not files:
        raise SealError(f"refuse: no files matching {pattern!r} in {directory}")
    pack = out or (directory / f"{directory.name}.proofpack")
    return seal_paths(
        files,
        out=pack,
        claims=claims,
        steps=steps,
        dry_run=dry_run,
        embed=embed,
        sign=sign,
        make_zip=make_zip,
        preset=preset,
        journal=journal,
    )


def seal_text(
    text: str,
    *,
    name: str = "stdin.txt",
    out: Path,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    dry_run: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
) -> SealResult:
    if preset:
        try:
            claims, steps = apply_preset(preset, claims=claims, steps=steps)
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    digest, size = sha256_text(text)
    claim_objs = _parse_claims(claims)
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
        embedded=True,
        files=[FileEntry(name=name, sha256=digest, size_bytes=size)],
    )
    if dry_run:
        return _finish(manifest, out, dry_run=True, sign=sign, make_zip=False, journal=False)

    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(text, encoding="utf-8")
    return _finish(
        manifest,
        out,
        dry_run=False,
        sign=sign,
        make_zip=make_zip,
        journal=journal,
    )
