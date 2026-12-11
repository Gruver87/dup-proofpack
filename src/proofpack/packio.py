"""Portable zip packs (.proofpack.zip)."""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from proofpack.paths import find_pack_manifest, manifest_path


class PackIOError(Exception):
    pass


def export_zip(pack_dir: Path, *, out: Path | None = None) -> Path:
    """Zip an existing *.proofpack directory."""
    try:
        find_pack_manifest(pack_dir)
    except FileNotFoundError as exc:
        raise PackIOError(str(exc)) from exc
    pack_dir = pack_dir if pack_dir.is_dir() else find_pack_manifest(pack_dir).parent
    dest = out or Path(str(pack_dir) + ".zip")
    if dest.exists():
        dest.unlink()
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(pack_dir.rglob("*")):
            if path.is_file():
                zf.write(path, arcname=path.relative_to(pack_dir).as_posix())
    return dest


def import_zip(zip_path: Path, *, out: Path | None = None) -> Path:
    """Extract a .proofpack.zip into a directory with manifest.json."""
    if not zip_path.is_file():
        raise PackIOError(f"not a file: {zip_path}")
    dest = out or Path(str(zip_path).removesuffix(".zip"))
    if dest.suffix == ".zip":
        dest = Path(str(dest) + ".proofpack")
    if dest.exists():
        raise PackIOError(f"refuse: destination exists: {dest}")
    dest.mkdir(parents=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest)
    man = manifest_path(dest)
    if not man.is_file():
        # maybe nested single folder
        subs = [p for p in dest.iterdir() if p.is_dir()]
        if len(subs) == 1 and manifest_path(subs[0]).is_file():
            nested = subs[0]
            for child in nested.iterdir():
                shutil.move(str(child), str(dest / child.name))
            nested.rmdir()
        if not man.is_file():
            raise PackIOError("zip has no manifest.json")
    return dest
