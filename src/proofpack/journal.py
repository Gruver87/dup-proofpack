"""Hash-chained local journal of seal/verify actions."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proofpack.hashutil import sha256_bytes

GENESIS_PREV = "0" * 64


def default_journal_path() -> Path:
    local = Path.home() / "AppData" / "Local" / "DUP Labs" / "ProofPack"
    if (Path.home() / "AppData" / "Local").is_dir():
        return local / "journal.jsonl"
    return Path.home() / ".proofpack" / "journal.jsonl"


def _event_hash(prev: str, body: dict[str, Any]) -> str:
    payload = {"prev_sha256": prev, **body}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return sha256_bytes(raw)


def _tail_hashes(path: Path) -> tuple[str, str | None]:
    """Return (prev_for_next, last_event_sha256)."""
    if not path.is_file():
        return GENESIS_PREV, None
    last_hash = None
    prev = GENESIS_PREV
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        last_hash = str(row.get("event_sha256") or "")
        prev = last_hash or prev
    return (last_hash or GENESIS_PREV), last_hash


def append_event(event: dict[str, Any], *, path: Path | None = None) -> Path:
    jp = path or default_journal_path()
    jp.parent.mkdir(parents=True, exist_ok=True)
    prev, _ = _tail_hashes(jp)
    body = {
        "at": datetime.now(timezone.utc).isoformat(),
        **event,
    }
    # hash excludes event_sha256 itself
    event_sha = _event_hash(prev, body)
    row = {"prev_sha256": prev, **body, "event_sha256": event_sha}
    with jp.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return jp


def read_events(*, path: Path | None = None, limit: int = 50) -> list[dict[str, Any]]:
    jp = path or default_journal_path()
    if not jp.is_file():
        return []
    lines = jp.read_text(encoding="utf-8").splitlines()
    out: list[dict[str, Any]] = []
    for line in lines[-max(1, limit) :]:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def verify_journal(*, path: Path | None = None) -> dict[str, Any]:
    jp = path or default_journal_path()
    if not jp.is_file():
        return {
            "ok": True,
            "empty": True,
            "events": 0,
            "note": "no journal file",
        }
    prev = GENESIS_PREV
    count = 0
    for lineno, line in enumerate(jp.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "error": f"invalid JSON at line {lineno}", "events": count}
        if not isinstance(row, dict):
            return {"ok": False, "error": f"non-object at line {lineno}", "events": count}
        got_prev = str(row.get("prev_sha256") or "")
        got_hash = str(row.get("event_sha256") or "")
        if got_prev != prev:
            return {
                "ok": False,
                "error": f"prev_sha256 break at line {lineno}",
                "events": count,
                "expected_prev": prev,
                "got_prev": got_prev,
            }
        body = {k: v for k, v in row.items() if k not in ("prev_sha256", "event_sha256")}
        expect = _event_hash(prev, body)
        if expect != got_hash:
            return {
                "ok": False,
                "error": f"event_sha256 mismatch at line {lineno}",
                "events": count,
            }
        prev = got_hash
        count += 1
    return {
        "ok": True,
        "empty": count == 0,
        "events": count,
        "head_sha256": prev if count else None,
        "note": "hash chain intact (local self-reported journal — not independent witness)",
    }
