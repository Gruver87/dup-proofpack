"""Append-only local journal of seal/verify actions (dashboard + CLI)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def default_journal_path() -> Path:
    local = Path.home() / "AppData" / "Local" / "DUP Labs" / "ProofPack"
    if (Path.home() / "AppData" / "Local").is_dir():
        return local / "journal.jsonl"
    return Path.home() / ".proofpack" / "journal.jsonl"


def append_event(event: dict[str, Any], *, path: Path | None = None) -> Path:
    jp = path or default_journal_path()
    jp.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "at": datetime.now(timezone.utc).isoformat(),
        **event,
    }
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
