"""Seal file(s) into a ProofPack directory (manifest + hash; optional embed/sign)."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from proofpack import (
    EVIDENCE_HASH_ONLY,
    EVIDENCE_SIGNED_LOCAL,
    EVIDENCE_SIGNED_WITNESS,
    STATUS_INCOMPLETE,
    STATUS_SEALED,
)
from proofpack.attack_surface import build_attack_surface, save_attack_surface
from proofpack.caps import CapsError, check_batch_count, check_embed_allowed, check_file_size, resolve_strict
from proofpack.registry_proof import build_inclusion_for_event, save_inclusion
from proofpack.hashutil import sha256_file, sha256_text
from proofpack.journal import append_event
from proofpack.manifest import (
    Claim,
    FileEntry,
    Gap,
    Manifest,
    Step,
    finalize_manifest,
    load_manifest,
    parse_claim,
    parse_gap,
    save_manifest,
    utc_now_iso,
)
from proofpack.merkle import merkle_root_hex
from proofpack.packio import export_zip
from proofpack.paths import default_pack_dir, find_pack_manifest, manifest_path
from proofpack.policy import PolicyError, check_claims_and_steps
from proofpack.presets import apply_preset
from proofpack.profiles import PROFILE_HYBRID, PROFILE_LOCAL, normalize_profile
from proofpack.registry import RegistryError, register_seal
from proofpack.sign import SignError, add_witness, sign_manifest
from proofpack import TEMPORAL_PENDING, TEMPORAL_REFUSED
from proofpack.temporal import (
    TemporalState,
    commitment_sha256,
    save_temporal,
    utc_now,
    write_commitment_bin,
)


class SealError(Exception):
    """Fail-closed seal refusal."""


@dataclass(frozen=True)
class SealResult:
    pack_dir: Path
    manifest_path: Path
    manifest: Manifest
    dry_run: bool
    zip_path: Path | None = None
    temporal: TemporalState | None = None

    @property
    def status(self) -> str:
        return self.manifest.status


def _refuse_overwrite(pack: Path, *, allow_replace: bool) -> None:
    """Refuse rewrite of an existing sealed or aborted pack.

    Must run **before** any mkdir / embed copy / text write so a refused
    re-seal cannot clobber prior evidence bytes. A non-empty directory alone
    (no manifest / ABORTED) is not a refuse signal.
    """
    man = manifest_path(pack)
    aborted = pack / "ABORTED.json"
    if allow_replace:
        return
    if man.is_file() or aborted.is_file():
        raise SealError(
            f"refuse: pack already exists (anti-rewrite): {pack}. "
            "Choose a new -o path, use --prev lineage, or pass --allow-replace "
            "(replace destroys prior local evidence — not recommended)."
        )


def _require_hybrid_tip_quorum(profile: str, tip_quorum: int) -> None:
    """Hybrid advertises OTS + DUP tip 2-of-3 — refuse silent quorum downgrade."""
    if normalize_profile(profile) != PROFILE_HYBRID:
        return
    if int(tip_quorum) < 2:
        raise SealError(
            "refuse: hybrid requires tip_quorum>=2 "
            f"(got {tip_quorum}; 1-of-N would paint a weak tip green)."
        )


def _parse_claims(claims: list[str] | None) -> list[Claim]:
    out: list[Claim] = []
    for raw in claims or []:
        try:
            out.append(parse_claim(raw))
        except ValueError as exc:
            raise SealError(str(exc)) from exc
    return out


def _parse_gaps(gaps: list[str] | None) -> list[Gap]:
    return [parse_gap(g) for g in (gaps or []) if str(g).strip()]


def _policy(claims: list[str] | None, steps: list[str] | None) -> None:
    try:
        check_claims_and_steps(claims, steps)
    except PolicyError as exc:
        raise SealError(str(exc)) from exc


def _write_digest_sidecar(pack: Path, manifest: Manifest) -> None:
    if not manifest.manifest_sha256:
        return
    (pack / "manifest_sha256.txt").write_text(
        manifest.manifest_sha256 + "\n", encoding="utf-8"
    )


def _lineage_prev(prev_pack: Path | None) -> str | None:
    if prev_pack is None:
        return None
    try:
        man = load_manifest(find_pack_manifest(prev_pack))
    except (OSError, ValueError, FileNotFoundError) as exc:
        raise SealError(f"refuse: cannot load --prev pack: {exc}") from exc
    if not man.manifest_sha256:
        raise SealError("refuse: --prev pack has no manifest_sha256")
    return man.manifest_sha256


def _finish(
    manifest: Manifest,
    pack: Path,
    *,
    dry_run: bool,
    sign: bool,
    witness_key_dir: Path | None,
    make_zip: bool,
    journal: bool,
    allow_replace: bool = False,
    register: bool = True,
    bind_dup_tip: bool = False,
    anchor_ots: bool = False,
    anchor_tsa: bool = False,
    anchor_rekor: bool = False,
    dup_commit: bool = False,
    profile: str = PROFILE_LOCAL,
    tip_quorum: int = 2,
    registry_path: Path | None = None,
) -> SealResult:
    try:
        profile = normalize_profile(profile)
    except ValueError as exc:
        raise SealError(str(exc)) from exc

    # Hybrid profile forces external steps
    if profile == PROFILE_HYBRID:
        anchor_ots = True
        bind_dup_tip = True
    _require_hybrid_tip_quorum(profile, tip_quorum)

    if manifest.files:
        manifest.files_merkle_root = merkle_root_hex(manifest.files)
    finalize_manifest(manifest)
    if sign:
        try:
            sign_manifest(manifest)
        except SignError as exc:
            raise SealError(str(exc)) from exc
    if witness_key_dir is not None:
        try:
            add_witness(manifest, key_dir=witness_key_dir)
        except SignError as exc:
            raise SealError(str(exc)) from exc

    man = manifest_path(pack)
    if dry_run:
        return SealResult(pack_dir=pack, manifest_path=man, manifest=manifest, dry_run=True)

    _refuse_overwrite(pack, allow_replace=allow_replace)
    pack.mkdir(parents=True, exist_ok=True)
    save_manifest(man, manifest)
    _write_digest_sidecar(pack, manifest)

    content = manifest.content_sha256 or ""
    mhash = manifest.manifest_sha256 or ""
    commit = commitment_sha256(mhash, content) if content and mhash else None
    temporal = TemporalState(
        profile=profile,
        commitment_sha256=commit,
        manifest_sha256=mhash or None,
        content_sha256=content or None,
        sealed_at_claim=manifest.sealed_at,
        observed_at=utc_now(),
        hybrid_external_ok=False if profile == PROFILE_HYBRID else None,
    )
    if commit:
        write_commitment_bin(pack, commit)

    if register and content and mhash:
        try:
            row = register_seal(
                content_sha256=content,
                manifest_sha256=mhash,
                sealed_at_claim=manifest.sealed_at,
                pack_dir=str(pack),
                prev_manifest_sha256=manifest.prev_manifest_sha256,
                path=registry_path,
            )
            temporal.registry_event_sha256 = str(row.get("event_sha256") or "")
            inclusion = build_inclusion_for_event(
                temporal.registry_event_sha256, path=registry_path
            )
            if inclusion is not None:
                save_inclusion(pack, inclusion)
        except RegistryError as exc:
            _abort_hybrid_pack(pack, profile)
            raise SealError(str(exc)) from exc

    save_temporal(pack, temporal)

    # External: DUP tip (2-of-3 by default when binding / hybrid)
    if bind_dup_tip:
        try:
            from proofpack.anchor_dup import fetch_dup_tip, tip_receipts

            if normalize_profile(profile) == PROFILE_HYBRID:
                q = max(2, int(tip_quorum))
            else:
                q = tip_quorum if tip_quorum > 1 else 1
            temporal.dup_tip = fetch_dup_tip(quorum=q)
            temporal.receipts.extend(tip_receipts(temporal.dup_tip))
            save_temporal(pack, temporal)
        except ImportError as exc:
            temporal.anchor_status = TEMPORAL_REFUSED
            temporal.hybrid_external_ok = False
            save_temporal(pack, temporal)
            _abort_hybrid_pack(pack, profile)
            raise SealError(
                "refuse: DUP tip rail unavailable — install optional deps / check import "
                f"({exc}). Not a silent network refuse."
            ) from exc
        except Exception as exc:  # noqa: BLE001 — transport / tip errors stay fail-closed
            temporal.anchor_status = TEMPORAL_REFUSED
            temporal.hybrid_external_ok = False
            save_temporal(pack, temporal)
            _abort_hybrid_pack(pack, profile)
            raise SealError(str(exc)) from exc

    # External: OpenTimestamps
    if anchor_ots:
        try:
            from proofpack.anchor_ots import stamp_pack

            temporal = stamp_pack(pack)
            temporal.profile = profile
            if temporal.anchor_status == TEMPORAL_PENDING:
                pass
            save_temporal(pack, temporal)
        except ImportError as exc:
            temporal.anchor_status = TEMPORAL_REFUSED
            temporal.hybrid_external_ok = False
            save_temporal(pack, temporal)
            _abort_hybrid_pack(pack, profile)
            raise SealError(
                "refuse: OTS rail unavailable — pip install 'dup-proofpack[anchor]' "
                f"({exc}). Import miss ≠ honest network refuse."
            ) from exc
        except Exception as exc:  # noqa: BLE001 — calendar / network refuse stays fail-closed
            temporal.anchor_status = TEMPORAL_REFUSED
            temporal.hybrid_external_ok = False
            save_temporal(pack, temporal)
            _abort_hybrid_pack(pack, profile)
            raise SealError(str(exc)) from exc

    if profile == PROFILE_HYBRID:
        ots_ok = temporal.anchor_status == TEMPORAL_PENDING or bool(temporal.ots_file)
        tip_ok = temporal.dup_tip is not None and bool(temporal.dup_tip.tip_hash)
        temporal.hybrid_external_ok = bool(ots_ok and tip_ok)
        if not temporal.hybrid_external_ok:
            temporal.anchor_status = TEMPORAL_REFUSED
            save_temporal(pack, temporal)
            _abort_hybrid_pack(pack, profile)
            raise SealError(
                "refuse: hybrid profile requires OTS submit + DUP tip quorum "
                "(network fail-closed — not painting anchored)"
            )
        save_temporal(pack, temporal)

    # Optional rails (never required for local/hybrid) — fail-closed on request
    if anchor_tsa:
        try:
            from proofpack.anchor_tsa import TsaError, stamp_pack_tsa

            temporal = stamp_pack_tsa(pack)
        except TsaError as exc:
            raise SealError(str(exc)) from exc
    if anchor_rekor:
        try:
            from proofpack.anchor_rekor import RekorError, stamp_pack_rekor

            temporal = stamp_pack_rekor(pack)
        except RekorError as exc:
            raise SealError(str(exc)) from exc
    if dup_commit:
        try:
            from proofpack.anchor_dup_commit import DupCommitError, stamp_pack_dup_commit

            temporal = stamp_pack_dup_commit(pack)
        except DupCommitError as exc:
            raise SealError(str(exc)) from exc

    # Residual Attack Surface snapshot (verify always recomputes; file is not trusted alone)
    if manifest.witnesses:
        _ev = EVIDENCE_SIGNED_WITNESS
    elif manifest.signature:
        _ev = EVIDENCE_SIGNED_LOCAL
    else:
        _ev = EVIDENCE_HASH_ONLY
    surface = build_attack_surface(manifest, evidence_class=_ev, temporal=temporal)
    save_attack_surface(pack, surface)

    zip_path = None
    if make_zip:
        zip_path = export_zip(pack)

    if journal:
        append_event(
            {
                "action": "seal",
                "profile": profile,
                "status": manifest.status,
                "pack_dir": str(pack),
                "content_sha256": manifest.content_sha256,
                "manifest_sha256": manifest.manifest_sha256,
                "commitment_sha256": commit,
                "signed": bool(manifest.signature),
                "witnesses": len(manifest.witnesses),
                "embedded": manifest.embedded,
                "session_closed": manifest.session_closed,
                "gaps": len(manifest.gaps),
                "anchor_status": temporal.anchor_status,
                "hybrid_external_ok": temporal.hybrid_external_ok,
                "residual_count": surface.residual_count,
                "attack_surface_sha256": surface.surface_sha256,
            }
        )
    return SealResult(
        pack_dir=pack,
        manifest_path=man,
        manifest=manifest,
        dry_run=False,
        zip_path=zip_path,
        temporal=temporal,
    )


def _abort_hybrid_pack(pack: Path, profile: str) -> None:
    """Hybrid fail-closed: do not leave a pack that looks sealed.

    Prefer rename to ``*.ABORTED`` + ``ABORTED.json`` (verify refuses).
    Only fall back to delete when rename fails.
    """
    if profile != PROFILE_HYBRID:
        return
    import json
    import shutil
    from datetime import datetime, timezone

    if not pack.is_dir():
        return
    marker = {
        "schema": "proofpack.aborted.v1",
        "reason": "hybrid_fail_closed",
        "aborted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": "Not a sealed pack. verify/find_pack_manifest must refuse.",
    }
    aborted_name = pack.name + ".ABORTED"
    dest = pack.with_name(aborted_name)
    try:
        if dest.exists():
            shutil.rmtree(dest)
        pack.rename(dest)
        (dest / "ABORTED.json").write_text(
            json.dumps(marker, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return
    except OSError:
        try:
            (pack / "ABORTED.json").write_text(
                json.dumps(marker, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
        shutil.rmtree(pack, ignore_errors=True)


def seal_path(
    source: Path,
    *,
    out: Path | None = None,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    gaps: list[str] | None = None,
    dry_run: bool = False,
    embed: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
    close: bool = False,
    prev: Path | None = None,
    witness_key_dir: Path | None = None,
    allow_exec: bool = False,
    max_bytes: int | None = None,
    allow_replace: bool = False,
    register: bool | None = None,
    bind_dup_tip: bool = False,
    anchor_ots: bool = False,
    anchor_tsa: bool = False,
    anchor_rekor: bool = False,
    dup_commit: bool = False,
    profile: str = PROFILE_LOCAL,
    tip_quorum: int = 2,
    registry_path: Path | None = None,
) -> SealResult:
    if register is None:
        register = journal
    try:
        source = resolve_strict(source)
    except CapsError as exc:
        raise SealError(str(exc)) from exc
    if not source.exists():
        raise SealError(f"refuse: path does not exist: {source}")
    if not source.is_file():
        raise SealError(f"refuse: only regular files here (got {source}); use seal_paths for batch")

    if preset:
        try:
            claims, steps = apply_preset(preset, claims=claims, steps=steps)
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    _policy(claims, steps)

    try:
        check_file_size(source, max_bytes=max_bytes or 2 * 1024 * 1024 * 1024)
        digest, size = sha256_file(source)
    except (OSError, CapsError) as exc:
        raise SealError(f"refuse: cannot read {source}: {exc}") from exc

    claim_objs = _parse_claims(claims)
    step_objs = [Step(text=s, at=utc_now_iso()) for s in (steps or []) if s.strip()]
    gap_objs = _parse_gaps(gaps)

    status = STATUS_SEALED if digest else STATUS_INCOMPLETE
    if close is False and any(
        c.key == "capture" and c.value.lower() in {"complete", "full"} for c in claim_objs
    ):
        # keep sealed hash but mark incomplete endpoint honesty
        status = STATUS_INCOMPLETE

    manifest = Manifest(
        status=status,
        content_sha256=digest,
        size_bytes=size,
        source_path=str(source.resolve()),
        source_name=source.name,
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
        gaps=gap_objs,
        embedded=embed,
        files=[FileEntry(name=source.name, sha256=digest, size_bytes=size)],
        prev_manifest_sha256=_lineage_prev(prev),
        session_closed=close,
        closed_at=utc_now_iso() if close else None,
    )

    pack = default_pack_dir(source, out=out)
    if dry_run:
        return _finish(
            manifest,
            pack,
            dry_run=True,
            sign=sign,
            witness_key_dir=witness_key_dir,
            make_zip=False,
            journal=False,
            profile=profile,
            tip_quorum=tip_quorum,
        )

    # Anti-rewrite before any disk mutation (F01).
    _refuse_overwrite(pack, allow_replace=allow_replace)
    _require_hybrid_tip_quorum(profile, tip_quorum)
    pack.mkdir(parents=True, exist_ok=True)
    if embed:
        try:
            check_embed_allowed(source, allow_exec=allow_exec)
        except CapsError as exc:
            raise SealError(str(exc)) from exc
        dest = pack / source.name
        if dest.resolve() != source.resolve():
            shutil.copy2(source, dest)
        manifest.embedded = True

    return _finish(
        manifest,
        pack,
        dry_run=False,
        sign=sign,
        witness_key_dir=witness_key_dir,
        make_zip=make_zip,
        journal=journal,
        allow_replace=allow_replace,
        register=register,
        bind_dup_tip=bind_dup_tip,
        anchor_ots=anchor_ots,
        anchor_tsa=anchor_tsa,
        anchor_rekor=anchor_rekor,
        dup_commit=dup_commit,
        profile=profile,
        tip_quorum=tip_quorum,
        registry_path=registry_path,
    )


def seal_paths(
    sources: list[Path],
    *,
    out: Path,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    gaps: list[str] | None = None,
    dry_run: bool = False,
    embed: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
    close: bool = False,
    prev: Path | None = None,
    witness_key_dir: Path | None = None,
    allow_exec: bool = False,
    allow_replace: bool = False,
    register: bool | None = None,
    bind_dup_tip: bool = False,
    anchor_ots: bool = False,
    anchor_tsa: bool = False,
    anchor_rekor: bool = False,
    dup_commit: bool = False,
    profile: str = PROFILE_LOCAL,
    tip_quorum: int = 2,
    registry_path: Path | None = None,
) -> SealResult:
    if register is None:
        register = journal
    if not sources:
        raise SealError("refuse: no files to seal")
    try:
        check_batch_count(len(sources))
    except CapsError as exc:
        raise SealError(str(exc)) from exc

    resolved: list[Path] = []
    for s in sources:
        try:
            p = resolve_strict(s)
        except CapsError as exc:
            raise SealError(str(exc)) from exc
        if not p.is_file():
            raise SealError(f"refuse: not a file: {p}")
        resolved.append(p)

    if preset:
        try:
            claims, steps = apply_preset(preset, claims=claims, steps=steps)
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    _policy(claims, steps)

    entries: list[FileEntry] = []
    for p in resolved:
        try:
            check_file_size(p)
            digest, size = sha256_file(p)
        except (OSError, CapsError) as exc:
            raise SealError(f"refuse: cannot read {p}: {exc}") from exc
        entries.append(FileEntry(name=p.name, sha256=digest, size_bytes=size))

    primary = entries[0]
    claim_objs = _parse_claims(claims)
    claim_objs.append(Claim(key="batch_count", value=str(len(entries)), kind="claim"))
    step_objs = [Step(text=s, at=utc_now_iso()) for s in (steps or []) if s.strip()]
    gap_objs = _parse_gaps(gaps)

    status = STATUS_SEALED
    if close is False and any(
        c.key == "capture" and c.value.lower() in {"complete", "full"} for c in claim_objs
    ):
        status = STATUS_INCOMPLETE

    manifest = Manifest(
        status=status,
        content_sha256=primary.sha256,
        size_bytes=sum(e.size_bytes for e in entries),
        source_path=str(resolved[0].resolve()),
        source_name=primary.name,
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
        gaps=gap_objs,
        embedded=embed,
        files=entries,
        prev_manifest_sha256=_lineage_prev(prev),
        session_closed=close,
        closed_at=utc_now_iso() if close else None,
    )

    if dry_run:
        return _finish(
            manifest,
            out,
            dry_run=True,
            sign=sign,
            witness_key_dir=witness_key_dir,
            make_zip=False,
            journal=False,
            profile=profile,
            tip_quorum=tip_quorum,
        )

    # Anti-rewrite before any disk mutation (F01).
    _refuse_overwrite(out, allow_replace=allow_replace)
    _require_hybrid_tip_quorum(profile, tip_quorum)
    out.mkdir(parents=True, exist_ok=True)
    if embed:
        for p in resolved:
            try:
                check_embed_allowed(p, allow_exec=allow_exec)
            except CapsError as exc:
                raise SealError(str(exc)) from exc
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
        witness_key_dir=witness_key_dir,
        make_zip=make_zip,
        journal=journal,
        allow_replace=allow_replace,
        register=register,
        bind_dup_tip=bind_dup_tip,
        anchor_ots=anchor_ots,
        anchor_tsa=anchor_tsa,
        anchor_rekor=anchor_rekor,
        dup_commit=dup_commit,
        profile=profile,
        tip_quorum=tip_quorum,
        registry_path=registry_path,
    )


def seal_directory(
    directory: Path,
    *,
    out: Path | None = None,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    gaps: list[str] | None = None,
    dry_run: bool = False,
    embed: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
    close: bool = False,
    prev: Path | None = None,
    witness_key_dir: Path | None = None,
    allow_exec: bool = False,
    pattern: str = "*",
    allow_replace: bool = False,
    register: bool | None = None,
    bind_dup_tip: bool = False,
    anchor_ots: bool = False,
    anchor_tsa: bool = False,
    anchor_rekor: bool = False,
    dup_commit: bool = False,
    profile: str = PROFILE_LOCAL,
    tip_quorum: int = 2,
    registry_path: Path | None = None,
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
        gaps=gaps,
        dry_run=dry_run,
        embed=embed,
        sign=sign,
        make_zip=make_zip,
        preset=preset,
        journal=journal,
        close=close,
        prev=prev,
        witness_key_dir=witness_key_dir,
        allow_exec=allow_exec,
        allow_replace=allow_replace,
        register=register,
        bind_dup_tip=bind_dup_tip,
        anchor_ots=anchor_ots,
        anchor_tsa=anchor_tsa,
        anchor_rekor=anchor_rekor,
        dup_commit=dup_commit,
        profile=profile,
        tip_quorum=tip_quorum,
        registry_path=registry_path,
    )


def seal_text(
    text: str,
    *,
    name: str = "stdin.txt",
    out: Path,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
    gaps: list[str] | None = None,
    dry_run: bool = False,
    sign: bool = False,
    make_zip: bool = False,
    preset: str | None = None,
    journal: bool = True,
    close: bool = False,
    prev: Path | None = None,
    witness_key_dir: Path | None = None,
    allow_replace: bool = False,
    register: bool | None = None,
    bind_dup_tip: bool = False,
    anchor_ots: bool = False,
    anchor_tsa: bool = False,
    anchor_rekor: bool = False,
    dup_commit: bool = False,
    profile: str = PROFILE_LOCAL,
    tip_quorum: int = 2,
    registry_path: Path | None = None,
) -> SealResult:
    if register is None:
        register = journal
    if preset:
        try:
            claims, steps = apply_preset(preset, claims=claims, steps=steps)
        except ValueError as exc:
            raise SealError(str(exc)) from exc

    _policy(claims, steps)

    digest, size = sha256_text(text)
    claim_objs = _parse_claims(claims)
    step_objs = [Step(text=s, at=utc_now_iso()) for s in (steps or []) if s.strip()]
    gap_objs = _parse_gaps(gaps)
    status = STATUS_SEALED
    if close is False and any(
        c.key == "capture" and c.value.lower() in {"complete", "full"} for c in claim_objs
    ):
        status = STATUS_INCOMPLETE

    manifest = Manifest(
        status=status,
        content_sha256=digest,
        size_bytes=size,
        source_path=None,
        source_name=name,
        sealed_at=utc_now_iso(),
        claims=claim_objs,
        steps=step_objs,
        gaps=gap_objs,
        embedded=True,
        files=[FileEntry(name=name, sha256=digest, size_bytes=size)],
        prev_manifest_sha256=_lineage_prev(prev),
        session_closed=close,
        closed_at=utc_now_iso() if close else None,
    )
    if dry_run:
        return _finish(
            manifest,
            out,
            dry_run=True,
            sign=sign,
            witness_key_dir=witness_key_dir,
            make_zip=False,
            journal=False,
            profile=profile,
            tip_quorum=tip_quorum,
        )

    # Anti-rewrite before any disk mutation (F01).
    _refuse_overwrite(out, allow_replace=allow_replace)
    _require_hybrid_tip_quorum(profile, tip_quorum)
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(text, encoding="utf-8")
    return _finish(
        manifest,
        out,
        dry_run=False,
        sign=sign,
        witness_key_dir=witness_key_dir,
        make_zip=make_zip,
        journal=journal,
        allow_replace=allow_replace,
        register=register,
        bind_dup_tip=bind_dup_tip,
        anchor_ots=anchor_ots,
        anchor_tsa=anchor_tsa,
        anchor_rekor=anchor_rekor,
        dup_commit=dup_commit,
        profile=profile,
        tip_quorum=tip_quorum,
        registry_path=registry_path,
    )


def close_pack(
    pack: Path,
    *,
    sign: bool = False,
    journal: bool = True,
    register: bool | None = None,
    registry_path: Path | None = None,
) -> SealResult:
    """Mark an existing pack session_closed=true (re-hash body → new manifest_sha256)."""
    try:
        man_path = find_pack_manifest(pack)
    except FileNotFoundError as exc:
        raise SealError(str(exc)) from exc
    manifest = load_manifest(man_path)
    if manifest.session_closed:
        raise SealError("refuse: pack already session_closed")
    old_hash = manifest.manifest_sha256
    # Closing changes body — drop old signatures (must re-sign)
    manifest.session_closed = True
    manifest.closed_at = utc_now_iso()
    manifest.signature = None
    manifest.witnesses = []
    if old_hash:
        manifest.prev_manifest_sha256 = old_hash
    if manifest.status == STATUS_INCOMPLETE and manifest.content_sha256:
        manifest.status = STATUS_SEALED
    if register is None:
        register = journal
    pack_dir = man_path.parent
    return _finish(
        manifest,
        pack_dir,
        dry_run=False,
        sign=sign,
        witness_key_dir=None,
        make_zip=False,
        journal=journal,
        allow_replace=True,
        register=bool(register),
        registry_path=registry_path,
    )
