"""Watch a sealed source file for post-seal mutation (integrity alarm)."""

from __future__ import annotations

import time
from pathlib import Path

from proofpack.hashutil import sha256_file
from proofpack.manifest import load_manifest
from proofpack.paths import find_pack_manifest
from proofpack.verify import verify_pack


class WatchError(Exception):
    pass


def watch_pack(
    pack: Path,
    *,
    content_path: Path | None = None,
    interval_sec: float = 2.0,
    once: bool = False,
) -> int:
    """Poll until mismatch/missing or KeyboardInterrupt. Returns exit code."""
    man = load_manifest(find_pack_manifest(pack))
    expected = man.content_sha256
    if not expected:
        raise WatchError("pack has no content_sha256")

    print(f"watch: expect {expected}")
    print(f"interval={interval_sec}s  Ctrl+C to stop")
    while True:
        result = verify_pack(pack, content_path=content_path, journal=False)
        ts = time.strftime("%H:%M:%S")
        if result.verdict != "ok":
            print(f"[{ts}] ALARM {result.verdict}: {result.note}")
            return 1
        path = result.checked_path
        size = path.stat().st_size if path and path.exists() else "?"
        print(f"[{ts}] ok size={size}")
        if once:
            return 0
        time.sleep(max(0.2, interval_sec))


def quick_hash_check(path: Path, expected_sha256: str) -> bool:
    digest, _ = sha256_file(path)
    return digest.lower() == expected_sha256.lower()
