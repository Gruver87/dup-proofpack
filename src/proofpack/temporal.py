"""Temporal sidecars — anti-backdate + hybrid external receipts.

sealed_at inside manifest is a *clock claim*. External time/witness comes from:
  - OpenTimestamps calendars → pending|anchored
  - Local registry → refuse backdates
  - DUP L1 tip 2-of-3 observation → tip binding (not endorsement)

Never: authentic / PASS / human-made.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proofpack import (
    TEMPORAL_ANCHORED,
    TEMPORAL_PENDING,
    TEMPORAL_UNANCHORED,
)
from proofpack.hashutil import sha256_bytes
from proofpack.profiles import PROFILE_LOCAL

TEMPORAL_FILE = "temporal.json"
OTS_FILE = "manifest.ots"


@dataclass
class ExternalReceipt:
    """What was submitted/observed externally — for audit, not green-paint."""

    kind: str  # ots_calendar | dup_tip | dup_tip_quorum
    url: str
    status: str  # submitted | pending | anchored | observed | refused
    observed_at: str
    inclusion_ref: str | None = None
    detail: str = ""


@dataclass
class DupTipBind:
    url: str
    height: int | None
    tip_hash: str | None
    observed_at: str
    quorum_size: int = 1
    quorum_required: int = 1
    agreeing_urls: list[str] = field(default_factory=list)
    note: str = (
        "Observed DUP /status tip at seal/anchor time. "
        "Proves this machine saw that tip then — not that L1 endorses content."
    )


@dataclass
class TemporalState:
    schema: str = "proofpack.temporal.v1"
    profile: str = PROFILE_LOCAL
    commitment_sha256: str | None = None
    manifest_sha256: str | None = None
    content_sha256: str | None = None
    sealed_at_claim: str | None = None
    observed_at: str | None = None
    anchor_status: str = TEMPORAL_UNANCHORED
    ots_file: str | None = None
    ots_bitcoin_height: int | None = None
    ots_attested_as_of: str | None = None
    ots_calendars: list[str] = field(default_factory=list)
    dup_tip: DupTipBind | None = None
    registry_event_sha256: str | None = None
    receipts: list[ExternalReceipt] = field(default_factory=list)
    hybrid_external_ok: bool | None = None
    tsa: dict[str, Any] | None = None
    rekor: dict[str, Any] | None = None
    dup_commit: dict[str, Any] | None = None
    notes: str = (
        "sealed_at in manifest is a local clock claim. "
        "Only anchored OpenTimestamps (Bitcoin attestation) is external time evidence. "
        "RFC 3161 TSA is a separate trust root (TSA key) — optional, fails differently from OTS. "
        "Rekor is optional public transparency — not required for local. "
        "dup_commit is an L1 submission receipt client — not on-chain by itself. "
        "Registry prevents local backdate stories for the same content. "
        "DUP tip bind is an observation, not a chain endorsement. "
        "profile=hybrid requires successful external submit (OTS) + tip quorum."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def commitment_sha256(manifest_sha256: str, content_sha256: str) -> str:
    raw = f"proofpack-commit-v1|{manifest_sha256.lower()}|{content_sha256.lower()}".encode()
    return sha256_bytes(raw)


def temporal_path(pack_dir: Path) -> Path:
    return pack_dir / TEMPORAL_FILE


def ots_path(pack_dir: Path) -> Path:
    return pack_dir / OTS_FILE


def load_temporal(pack_dir: Path) -> TemporalState | None:
    p = temporal_path(pack_dir)
    if not p.is_file():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    tip = data.get("dup_tip")
    dup = None
    if isinstance(tip, dict) and tip.get("url"):
        dup = DupTipBind(
            url=str(tip["url"]),
            height=tip.get("height"),
            tip_hash=tip.get("tip_hash"),
            observed_at=str(tip.get("observed_at") or ""),
            quorum_size=int(tip.get("quorum_size") or 1),
            quorum_required=int(tip.get("quorum_required") or 1),
            agreeing_urls=list(tip.get("agreeing_urls") or []),
            note=str(tip.get("note") or DupTipBind.__dataclass_fields__["note"].default),
        )
    receipts = [
        ExternalReceipt(
            kind=str(r.get("kind") or ""),
            url=str(r.get("url") or ""),
            status=str(r.get("status") or ""),
            observed_at=str(r.get("observed_at") or ""),
            inclusion_ref=r.get("inclusion_ref"),
            detail=str(r.get("detail") or ""),
        )
        for r in (data.get("receipts") or [])
        if isinstance(r, dict)
    ]
    return TemporalState(
        schema=str(data.get("schema") or "proofpack.temporal.v1"),
        profile=str(data.get("profile") or PROFILE_LOCAL),
        commitment_sha256=data.get("commitment_sha256"),
        manifest_sha256=data.get("manifest_sha256"),
        content_sha256=data.get("content_sha256"),
        sealed_at_claim=data.get("sealed_at_claim"),
        observed_at=data.get("observed_at"),
        anchor_status=str(data.get("anchor_status") or TEMPORAL_UNANCHORED),
        ots_file=data.get("ots_file"),
        ots_bitcoin_height=data.get("ots_bitcoin_height"),
        ots_attested_as_of=data.get("ots_attested_as_of"),
        ots_calendars=list(data.get("ots_calendars") or []),
        dup_tip=dup,
        registry_event_sha256=data.get("registry_event_sha256"),
        receipts=receipts,
        hybrid_external_ok=data.get("hybrid_external_ok"),
        tsa=data.get("tsa") if isinstance(data.get("tsa"), dict) else None,
        rekor=data.get("rekor") if isinstance(data.get("rekor"), dict) else None,
        dup_commit=data.get("dup_commit") if isinstance(data.get("dup_commit"), dict) else None,
        notes=str(data.get("notes") or TemporalState.__dataclass_fields__["notes"].default),
    )


def save_temporal(pack_dir: Path, state: TemporalState) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    p = temporal_path(pack_dir)
    p.write_text(json.dumps(state.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return p


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_commitment_bin(pack_dir: Path, commitment_hex: str) -> Path:
    import binascii

    digest = binascii.unhexlify(commitment_hex)
    if len(digest) != 32:
        raise ValueError("commitment must be 32 bytes")
    path = pack_dir / "commitment.bin"
    path.write_bytes(digest)
    return path


def assess_clock_vs_anchor(state: TemporalState) -> str | None:
    """Return warning note if sealed_at_claim looks inconsistent with OTS (soft)."""
    if state.anchor_status != TEMPORAL_ANCHORED or not state.ots_attested_as_of:
        return None
    try:
        claim = datetime.fromisoformat((state.sealed_at_claim or "").replace("Z", "+00:00"))
        attested = datetime.fromisoformat(state.ots_attested_as_of.replace("Z", "+00:00"))
    except ValueError:
        return None
    if claim > attested:
        delta = (claim - attested).total_seconds()
        if delta > 48 * 3600:
            return (
                f"clock_claim_after_anchor: sealed_at_claim is {delta:.0f}s after "
                "Bitcoin attestation — claim clock is not external time"
            )
    return None
