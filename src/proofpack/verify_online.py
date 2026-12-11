"""Offline vs online verify — hybrid external checks without painting green."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from proofpack import (
    TEMPORAL_ANCHORED,
    TEMPORAL_PENDING,
    TEMPORAL_REFUSED,
    TEMPORAL_UNANCHORED,
    VERIFY_MODE_OFFLINE,
    VERIFY_MODE_ONLINE,
)
from proofpack.profiles import PROFILE_HYBRID
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.temporal import load_temporal
from proofpack.verify import VerifyError, verify_pack


@dataclass
class HybridVerifyResult:
    mode: str
    local_ok: bool
    offline_report: dict[str, Any]
    online: dict[str, Any] = field(default_factory=dict)
    hybrid_ok: bool | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_pack_modes(
    pack: Path,
    *,
    content_path: Path | None = None,
    mode: str = VERIFY_MODE_OFFLINE,
    journal: bool = True,
    tip_quorum: int = 2,
    witness_threshold: int = 0,
    witness_authorized: set[str] | None = None,
) -> HybridVerifyResult:
    mode = (mode or VERIFY_MODE_OFFLINE).lower()
    if mode not in (VERIFY_MODE_OFFLINE, VERIFY_MODE_ONLINE):
        raise VerifyError(f"refuse: unknown verify mode {mode!r}")

    result = verify_pack(pack, content_path=content_path, journal=journal)
    report = build_honesty_report(
        result,
        witness_threshold=witness_threshold,
        witness_authorized=witness_authorized,
    )
    local_ok = integrity_ok(report)
    if witness_threshold > 0 and not report.witness_quorum.get("quorum_ok"):
        extra = f"witness quorum failed ({witness_threshold} required)"
        report.note = f"{report.note}; {extra}" if report.note else extra
    temporal = load_temporal(result.pack_manifest.parent)
    profile = temporal.profile if temporal else "local"

    out = HybridVerifyResult(
        mode=mode,
        local_ok=local_ok,
        offline_report=report.to_dict(),
        note=report.note,
    )

    if mode == VERIFY_MODE_OFFLINE:
        if profile == PROFILE_HYBRID:
            # hybrid pack verified offline cannot claim external_ok
            ext = temporal.hybrid_external_ok if temporal else None
            out.hybrid_ok = bool(local_ok and ext is True)
            out.note += (
                "; offline mode: hybrid_external_ok taken from seal-time receipts only "
                "(no live network re-check)"
            )
        return out

    # ONLINE
    online: dict[str, Any] = {
        "ots": None,
        "dup_tip": None,
        "network_ok": False,
    }
    pack_dir = result.pack_manifest.parent

    # OTS inspect / upgrade status (may need opentimestamps lib; no bitcoind)
    try:
        from proofpack.anchor_ots import inspect_ots, upgrade_pack_status, ots_available

        if ots_available() and (pack_dir / "manifest.ots").is_file():
            info = inspect_ots(pack_dir)
            online["ots"] = info
            if info.get("ok"):
                upgrade_pack_status(pack_dir)
                online["network_ok"] = True
        else:
            online["ots"] = {
                "ok": False,
                "status": TEMPORAL_UNANCHORED,
                "error": "no ots or opentimestamps not installed",
            }
    except Exception as exc:  # noqa: BLE001
        online["ots"] = {"ok": False, "error": str(exc), "status": TEMPORAL_REFUSED}

    # Live tip quorum re-check vs sealed observation
    try:
        from proofpack.anchor_dup import fetch_dup_tip_quorum

        live = fetch_dup_tip_quorum(quorum=tip_quorum)
        online["dup_tip"] = {
            "ok": True,
            "tip_hash": live.tip_hash,
            "height": live.height,
            "agreeing_urls": live.agreeing_urls,
        }
        online["network_ok"] = True
        sealed_hash = temporal.dup_tip.tip_hash if temporal and temporal.dup_tip else None
        online["dup_tip"]["matches_seal_observation"] = (
            sealed_hash is not None and sealed_hash == live.tip_hash
        )
    except Exception as exc:  # noqa: BLE001
        online["dup_tip"] = {"ok": False, "error": str(exc)}

    # Refresh temporal from disk after upgrade
    temporal = load_temporal(pack_dir)
    ots_status = (online.get("ots") or {}).get("status") or (
        temporal.anchor_status if temporal else TEMPORAL_UNANCHORED
    )
    tip_ok = bool((online.get("dup_tip") or {}).get("ok"))

    if profile == PROFILE_HYBRID:
        # hybrid online: local integrity + OTS at least pending + tip quorum live
        ots_ok = ots_status in (TEMPORAL_PENDING, TEMPORAL_ANCHORED)
        out.hybrid_ok = bool(local_ok and ots_ok and tip_ok)
        if not online.get("network_ok"):
            out.hybrid_ok = False
            out.note += "; online hybrid refused: network checks failed (fail-closed)"
        elif not out.hybrid_ok:
            out.note += "; online hybrid incomplete: need local_ok + ots pending/anchored + tip quorum"
    else:
        out.hybrid_ok = None

    out.online = online
    # update report temporal fields from refreshed file
    if temporal:
        out.offline_report["temporal_status"] = temporal.anchor_status
        out.offline_report["temporal"] = temporal.to_dict()
    return out
