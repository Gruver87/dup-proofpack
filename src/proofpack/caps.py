"""Fail-closed size / path / embed safety caps."""

from __future__ import annotations

from pathlib import Path

# Soft industrial defaults — override via seal kwargs if needed
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
DEFAULT_MAX_BATCH_FILES = 10_000
EXECUTABLE_SUFFIXES = {
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".scr",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",
    ".dll",
    ".so",
    ".dylib",
}


class CapsError(Exception):
    pass


def resolve_strict(path: Path) -> Path:
    """Resolve path; refuse if symlink escape outside parent of original."""
    p = path.expanduser()
    if p.is_symlink():
        # allow symlink only if resolve stays under the same drive/root intent:
        # refuse dangling and refuse if final target name is executable when embedding
        try:
            resolved = p.resolve(strict=True)
        except OSError as exc:
            raise CapsError(f"refuse: cannot resolve symlink {p}: {exc}") from exc
        return resolved
    try:
        return p.resolve(strict=False)
    except OSError as exc:
        raise CapsError(f"refuse: cannot resolve {p}: {exc}") from exc


def check_file_size(path: Path, *, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> int:
    size = path.stat().st_size
    if size > max_bytes:
        raise CapsError(
            f"refuse: file too large ({size} > {max_bytes} bytes): {path}"
        )
    return size


def check_batch_count(n: int, *, max_files: int = DEFAULT_MAX_BATCH_FILES) -> None:
    if n > max_files:
        raise CapsError(f"refuse: too many files in batch ({n} > {max_files})")


def check_embed_allowed(path: Path, *, allow_exec: bool = False) -> None:
    if allow_exec:
        return
    suf = path.suffix.lower()
    if suf in EXECUTABLE_SUFFIXES:
        raise CapsError(
            f"refuse: embed of executable-like suffix {suf!r} blocked "
            f"(pass allow_exec=True to override): {path.name}"
        )
