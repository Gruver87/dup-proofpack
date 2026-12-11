"""Pack directory naming helpers."""

from __future__ import annotations

from pathlib import Path


def default_pack_dir(source: Path, *, out: Path | None = None) -> Path:
    if out is not None:
        return out
    return source.resolve().parent / f"{source.name}.proofpack"


def manifest_path(pack_dir: Path) -> Path:
    return pack_dir / "manifest.json"


def find_pack_manifest(path: Path) -> Path:
    """Accept pack dir, manifest.json path, or sibling *.proofpack."""
    p = path.expanduser()
    if p.is_file() and p.name == "manifest.json":
        if (p.parent / "ABORTED.json").is_file():
            raise FileNotFoundError(
                f"refuse: pack aborted (hybrid fail-closed marker): {p.parent}"
            )
        return p
    if p.is_dir():
        if (p / "ABORTED.json").is_file():
            raise FileNotFoundError(
                f"refuse: pack aborted (hybrid fail-closed marker): {p}"
            )
        cand = p / "manifest.json"
        if cand.is_file():
            return cand
        raise FileNotFoundError(f"no manifest.json in {p}")
    sibling = Path(str(p) + ".proofpack") / "manifest.json"
    if sibling.is_file():
        if (sibling.parent / "ABORTED.json").is_file():
            raise FileNotFoundError(
                f"refuse: pack aborted (hybrid fail-closed marker): {sibling.parent}"
            )
        return sibling
    raise FileNotFoundError(f"cannot locate proofpack for {path}")
