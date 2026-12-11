"""OpenTimestamps anchor for pack commitment — external anti-backdate.

Stamps commitment.bin (32-byte commitment_sha256). Pending until Bitcoin
attestation. Proves existence-by-time of the commitment only — not authorship.

Optional: pip install 'dup-proofpack[anchor]'
"""

from __future__ import annotations

import binascii
import os
from pathlib import Path
from typing import Any

from proofpack import TEMPORAL_ANCHORED, TEMPORAL_PENDING, TEMPORAL_UNANCHORED
from proofpack.temporal import (
    OTS_FILE,
    ExternalReceipt,
    TemporalState,
    load_temporal,
    ots_path,
    save_temporal,
    utc_now,
)

DEFAULT_CALENDARS = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
)

COMMITMENT_BIN = "commitment.bin"


class AnchorError(Exception):
    pass


def ots_available() -> bool:
    try:
        import opentimestamps  # noqa: F401

        return True
    except ImportError:
        return False


def _require_ots() -> None:
    if not ots_available():
        raise AnchorError(
            "refuse: opentimestamps not installed. "
            "pip install 'dup-proofpack[anchor]' or pip install opentimestamps"
        )


def write_commitment_bin(pack_dir: Path, commitment_hex: str) -> Path:
    try:
        digest = binascii.unhexlify(commitment_hex)
    except binascii.Error as exc:
        raise AnchorError(f"refuse: bad commitment hex: {exc}") from exc
    if len(digest) != 32:
        raise AnchorError("refuse: commitment must be 32-byte sha256 hex")
    path = pack_dir / COMMITMENT_BIN
    path.write_bytes(digest)
    return path


def stamp_commitment_file(
    commitment_bin: Path,
    *,
    out_ots: Path,
    calendars: list[str] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    _require_ots()
    from opentimestamps.calendar import RemoteCalendar
    from opentimestamps.core.op import OpAppend, OpSHA256
    from opentimestamps.core.timestamp import DetachedTimestampFile

    with commitment_bin.open("rb") as fd:
        detached = DetachedTimestampFile.from_fd(OpSHA256(), fd)

    nonce_stamp = detached.timestamp.ops.add(OpAppend(os.urandom(16)))
    merkle_root = nonce_stamp.ops.add(OpSHA256())

    cals = calendars or list(DEFAULT_CALENDARS)
    submitted: list[str] = []
    errors: list[str] = []
    for url in cals:
        try:
            RemoteCalendar(url).submit(merkle_root.msg, timeout=timeout)
            submitted.append(url)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")

    if not submitted:
        raise AnchorError(
            "refuse: all OpenTimestamps calendars failed: " + "; ".join(errors)
        )

    out_ots.parent.mkdir(parents=True, exist_ok=True)
    with out_ots.open("wb") as f:
        detached.serialize(f)

    now = utc_now()
    receipts = [
        ExternalReceipt(
            kind="ots_calendar",
            url=u,
            status="submitted",
            observed_at=now,
            inclusion_ref=u,
            detail="calendar accept; Bitcoin confirm pending",
        )
        for u in submitted
    ]
    return {
        "ok": True,
        "ots_path": str(out_ots),
        "calendars_submitted": submitted,
        "calendar_errors": errors,
        "receipts": receipts,
        "status": TEMPORAL_PENDING,
        "note": (
            "OTS pending Bitcoin confirmation (typically hours). "
            "Proves commitment existed by block time — not authorship / authentic."
        ),
    }


def stamp_pack(pack_dir: Path, *, calendars: list[str] | None = None) -> TemporalState:
    state = load_temporal(pack_dir)
    if state is None or not state.commitment_sha256:
        raise AnchorError(
            "refuse: no temporal.json commitment — seal first "
            "(seal writes temporal sidecar + registry)"
        )
    if ots_path(pack_dir).is_file():
        raise AnchorError(
            "refuse: OTS already present — use `proofpack anchor-upgrade`"
        )

    cbin = write_commitment_bin(pack_dir, state.commitment_sha256)
    result = stamp_commitment_file(
        cbin, out_ots=ots_path(pack_dir), calendars=calendars
    )
    state.ots_file = OTS_FILE
    state.anchor_status = TEMPORAL_PENDING
    state.ots_calendars = list(result.get("calendars_submitted") or [])
    for r in result.get("receipts") or []:
        state.receipts.append(r)
    save_temporal(pack_dir, state)
    return state


def inspect_ots(pack_dir: Path) -> dict[str, Any]:
    """Read .ots without Bitcoin node — pending vs has block attestation path."""
    ots = ots_path(pack_dir)
    if not ots.is_file():
        return {
            "ok": False,
            "status": TEMPORAL_UNANCHORED,
            "error": "no .ots file",
        }
    _require_ots()

    from opentimestamps.core.notary import (
        BitcoinBlockHeaderAttestation,
        PendingAttestation,
    )
    from opentimestamps.core.timestamp import DetachedTimestampFile

    with ots.open("rb") as f:
        detached = DetachedTimestampFile.deserialize(f)

    pending = 0
    bitcoin = 0
    heights: list[int] = []
    for _msg, attestation in detached.timestamp.all_attestations():
        if isinstance(attestation, PendingAttestation):
            pending += 1
        elif isinstance(attestation, BitcoinBlockHeaderAttestation):
            bitcoin += 1
            heights.append(int(attestation.height))

    if bitcoin:
        return {
            "ok": True,
            "status": TEMPORAL_ANCHORED,
            "pending": pending,
            "bitcoin_attestations": bitcoin,
            "heights": heights,
            "node_verified": False,
            "note": (
                "OTS contains BitcoinBlockHeaderAttestation path(s). "
                "Full header verify needs bitcoind (`ots verify`). "
                "ProofPack records structural anchored_path — not node-verified consensus."
            ),
        }
    return {
        "ok": True,
        "status": TEMPORAL_PENDING,
        "pending": pending,
        "bitcoin_attestations": 0,
        "heights": [],
        "node_verified": False,
        "note": "OTS pending calendar → Bitcoin confirmation",
    }


def upgrade_pack_status(pack_dir: Path) -> TemporalState:
    """Refresh temporal.json from .ots inspection."""
    state = load_temporal(pack_dir)
    if state is None:
        raise AnchorError("refuse: no temporal.json")
    info = inspect_ots(pack_dir)
    if info.get("error") and not ots_path(pack_dir).is_file():
        raise AnchorError(str(info.get("error")))
    if info.get("ok"):
        state.anchor_status = str(info["status"])
        heights = info.get("heights") or []
        if heights:
            state.ots_bitcoin_height = min(heights)
        save_temporal(pack_dir, state)
    return state
