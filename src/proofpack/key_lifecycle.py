"""Local key lifecycle — burn / rotate / revoke notices (not a CA trust list).

C2PA academia (2026) shows validators lag on revocation. ProofPack refuses
trust-list theatre; instead we keep an operator-local hash-chained notice log
and surface it as a triad rail: key_status = satisfied|contradicted|unavailable.

Proves only: this machine recorded a burn/rotate/revoke for a pubkey.
Does not prove global revocation, PKI, or authorship.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proofpack.evidence import CONTRADICTED, SATISFIED, UNAVAILABLE
from proofpack.hashutil import sha256_bytes
from proofpack.journal import GENESIS_PREV
from proofpack.manifest import Manifest

LIFECYCLE_NAME = "key_lifecycle.jsonl"
SCHEMA_EVENT = "proofpack.key_lifecycle_event.v1"

EVENT_BURN = "burn"
EVENT_ROTATE = "rotate"
EVENT_REVOKE_NOTICE = "revoke_notice"

_TERMINAL = frozenset({EVENT_BURN, EVENT_REVOKE_NOTICE})


class KeyLifecycleError(Exception):
    pass


def default_lifecycle_path() -> Path:
    import os

    override = os.environ.get("PROOFPACK_KEY_LIFECYCLE", "").strip()
    if override:
        return Path(override)
    local = Path.home() / "AppData" / "Local" / "DUP Labs" / "ProofPack"
    if (Path.home() / "AppData" / "Local").is_dir():
        return local / LIFECYCLE_NAME
    return Path.home() / ".proofpack" / LIFECYCLE_NAME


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


def append_lifecycle_event(
    *,
    public_key_hex: str,
    event: str,
    reason: str = "",
    replaces_public_key_hex: str | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    pk = public_key_hex.strip().lower()
    if not pk or len(pk) != 64:
        raise KeyLifecycleError("refuse: public_key_hex must be 32-byte Ed25519 hex (64 chars)")
    ev = event.strip().lower()
    if ev not in (EVENT_BURN, EVENT_ROTATE, EVENT_REVOKE_NOTICE):
        raise KeyLifecycleError(f"refuse: unknown lifecycle event {event!r}")
    jp = path or default_lifecycle_path()
    jp.parent.mkdir(parents=True, exist_ok=True)
    prev = _tail_prev(jp)
    body = {
        "schema": SCHEMA_EVENT,
        "at": datetime.now(timezone.utc).isoformat(),
        "event": ev,
        "public_key_hex": pk,
        "replaces_public_key_hex": (replaces_public_key_hex or "").lower() or None,
        "reason": reason or "",
        "note": (
            "Operator-local key notice — not a CA revocation list, not global PKI. "
            "Burned keys must not sign new packs; verify surfaces key_status=contradicted."
        ),
    }
    event_sha = _event_hash(prev, body)
    row = {"prev_sha256": prev, **body, "event_sha256": event_sha}
    with jp.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def terminal_events_for_pubkey(
    public_key_hex: str, *, path: Path | None = None
) -> list[dict[str, Any]]:
    pk = public_key_hex.strip().lower()
    return [
        r
        for r in _iter_rows(path or default_lifecycle_path())
        if str(r.get("public_key_hex") or "").lower() == pk
        and str(r.get("event") or "").lower() in _TERMINAL
    ]


def is_pubkey_burned(public_key_hex: str, *, path: Path | None = None) -> bool:
    return bool(terminal_events_for_pubkey(public_key_hex, path=path))


def inspect_key_status(
    manifest: Manifest,
    *,
    path: Path | None = None,
) -> dict[str, str]:
    """Triad rail for the pack's local signing key (witnesses checked separately)."""
    sig = manifest.signature
    if sig is None or not sig.public_key_hex:
        return {
            "status": UNAVAILABLE,
            "detail": "unsigned pack — no local signing key to check against lifecycle log",
        }
    pk = sig.public_key_hex.strip().lower()
    jp = path or default_lifecycle_path()
    if not jp.is_file():
        return {
            "status": UNAVAILABLE,
            "detail": (
                "no key_lifecycle.jsonl on this machine — "
                "revocation story unsigned (run proofpack key-burn / key-rotate)"
            ),
        }
    terminal = terminal_events_for_pubkey(pk, path=jp)
    if terminal:
        last = terminal[-1]
        return {
            "status": CONTRADICTED,
            "detail": (
                f"signing pubkey has local {last.get('event')} notice "
                f"at {last.get('at')} — refuse trust in new seals from this key"
            ),
        }
    return {
        "status": SATISFIED,
        "detail": "signing pubkey has no local burn/revoke notice in key_lifecycle.jsonl",
    }


def burn_current_key(
    *,
    reason: str = "",
    key_dir: Path | None = None,
    lifecycle_path: Path | None = None,
    public_key_hex: str | None = None,
) -> dict[str, Any]:
    from proofpack.sign import load_keypair_info

    if public_key_hex:
        pk = public_key_hex.strip().lower()
    else:
        info = load_keypair_info(key_dir=key_dir)
        pk = info.public_key_hex.lower()
    return append_lifecycle_event(
        public_key_hex=pk,
        event=EVENT_BURN,
        reason=reason or "operator burn",
        path=lifecycle_path,
    )


def rotate_current_key(
    *,
    reason: str = "",
    key_dir: Path | None = None,
    lifecycle_path: Path | None = None,
) -> dict[str, Any]:
    """Burn current pubkey notice, then force-generate a new keypair."""
    from proofpack.sign import generate_keypair, load_keypair_info

    old = load_keypair_info(key_dir=key_dir)
    burn = append_lifecycle_event(
        public_key_hex=old.public_key_hex,
        event=EVENT_BURN,
        reason=reason or "rotate: burn previous",
        path=lifecycle_path,
    )
    new = generate_keypair(key_dir=key_dir, force=True)
    rot = append_lifecycle_event(
        public_key_hex=new.public_key_hex,
        event=EVENT_ROTATE,
        reason=reason or "rotate: new key active",
        replaces_public_key_hex=old.public_key_hex,
        path=lifecycle_path,
    )
    return {
        "burned": burn,
        "rotated": rot,
        "old_public_key_hex": old.public_key_hex.lower(),
        "new_public_key_hex": new.public_key_hex.lower(),
        "note": (
            "Local rotate complete — not a CA reissue. "
            "Old key burn is machine-local; publish out-of-band if peers must learn."
        ),
    }
