"""Local commitment registry — DUP tip-safety style refuse for backdates.

Inspired by industrial tip/WS honesty: once a content digest is registered,
a later seal that claims an earlier sealed_at without lineage is REFUSED.
This is local self-reported ordering + wall clock — not Bitcoin. Pair with OTS.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proofpack.hashutil import sha256_bytes
from proofpack.journal import GENESIS_PREV

REGISTRY_NAME = "seal_registry.jsonl"


class RegistryError(Exception):
    pass


def default_registry_path() -> Path:
    local = Path.home() / "AppData" / "Local" / "DUP Labs" / "ProofPack"
    if (Path.home() / "AppData" / "Local").is_dir():
        return local / REGISTRY_NAME
    return Path.home() / ".proofpack" / REGISTRY_NAME


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _event_hash(prev: str, body: dict[str, Any]) -> str:
    payload = {"prev_sha256": prev, **body}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return sha256_bytes(raw)


def _iter_rows(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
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


def _tail_prev(path: Path) -> str:
    rows = _iter_rows(path)
    if not rows:
        return GENESIS_PREV
    return str(rows[-1].get("event_sha256") or GENESIS_PREV)


def entries_for_content(content_sha256: str, *, path: Path | None = None) -> list[dict[str, Any]]:
    dig = content_sha256.lower()
    return [
        r
        for r in _iter_rows(path or default_registry_path())
        if str(r.get("content_sha256") or "").lower() == dig
    ]


def check_backdate(
    *,
    content_sha256: str,
    sealed_at_claim: str | None,
    prev_manifest_sha256: str | None,
    path: Path | None = None,
) -> None:
    """Refuse sealed_at claim earlier than a prior registry observation for same content.

    Exception: lineage via prev_manifest_sha256 pointing at a known prior pack.
    """
    claim_dt = _parse_iso(sealed_at_claim)
    prior = entries_for_content(content_sha256, path=path)
    if not prior:
        return
    # Known prior manifest hashes for lineage
    known_manifests = {str(r.get("manifest_sha256") or "").lower() for r in prior}
    if prev_manifest_sha256 and prev_manifest_sha256.lower() in known_manifests:
        return

    latest_obs = None
    for r in prior:
        obs = _parse_iso(str(r.get("observed_at") or ""))
        if obs and (latest_obs is None or obs > latest_obs):
            latest_obs = obs

    if claim_dt and latest_obs and claim_dt < latest_obs:
        raise RegistryError(
            "refuse backdate_suspect: sealed_at claim is earlier than a prior "
            f"registry observation for the same content_sha256 "
            f"(claim={sealed_at_claim}, prior_observed_at={latest_obs.isoformat()}). "
            "Use --prev lineage to a known pack, or do not forge wall-clock."
        )


def register_seal(
    *,
    content_sha256: str,
    manifest_sha256: str,
    sealed_at_claim: str | None,
    pack_dir: str,
    prev_manifest_sha256: str | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    check_backdate(
        content_sha256=content_sha256,
        sealed_at_claim=sealed_at_claim,
        prev_manifest_sha256=prev_manifest_sha256,
        path=path,
    )
    jp = path or default_registry_path()
    jp.parent.mkdir(parents=True, exist_ok=True)
    prev = _tail_prev(jp)
    body = {
        "at": datetime.now(timezone.utc).isoformat(),
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "content_sha256": content_sha256,
        "manifest_sha256": manifest_sha256,
        "sealed_at_claim": sealed_at_claim,
        "prev_manifest_sha256": prev_manifest_sha256,
        "pack_dir": pack_dir,
        "note": (
            "Local registry observation — ordering evidence on this machine only. "
            "Not Bitcoin / not authorship. Pair with OpenTimestamps for external time."
        ),
    }
    event_sha = _event_hash(prev, body)
    row = {"prev_sha256": prev, **body, "event_sha256": event_sha}
    with jp.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def verify_registry(*, path: Path | None = None) -> dict[str, Any]:
    jp = path or default_registry_path()
    if not jp.is_file():
        return {"ok": True, "empty": True, "events": 0}
    prev = GENESIS_PREV
    count = 0
    for lineno, line in enumerate(jp.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "error": f"bad JSON line {lineno}"}
        if str(row.get("prev_sha256")) != prev:
            return {"ok": False, "error": f"chain break line {lineno}"}
        body = {k: v for k, v in row.items() if k not in ("prev_sha256", "event_sha256")}
        if _event_hash(prev, body) != row.get("event_sha256"):
            return {"ok": False, "error": f"hash mismatch line {lineno}"}
        prev = str(row.get("event_sha256"))
        count += 1
    return {"ok": True, "events": count, "head_sha256": prev if count else None}
