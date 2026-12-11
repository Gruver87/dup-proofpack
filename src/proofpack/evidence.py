"""Evidence triad — borrowed from SLSA/attestation verifier practice, DUP-flavored.

Peers often collapse missing evidence and bad evidence into one red light.
We keep three outcomes per rail (Lin Clark / Sigstore fail-closed guidance):

  satisfied     — evidence present and checks out
  contradicted  — evidence present and fails
  unavailable   — required/expected evidence absent (not the same as pass)

Never: authentic / PASS / human-made.
"""

from __future__ import annotations

from typing import Any

from proofpack import (
    SIG_INVALID,
    SIG_NONE,
    SIG_UNSIGNED,
    SIG_VALID,
    TEMPORAL_ANCHORED,
    TEMPORAL_PENDING,
    TEMPORAL_REFUSED,
    TEMPORAL_UNANCHORED,
    VERIFY_MISMATCH,
    VERIFY_MISSING,
    VERIFY_OK,
)

SATISFIED = "satisfied"
CONTRADICTED = "contradicted"
UNAVAILABLE = "unavailable"


def _rail(status: str, detail: str = "") -> dict[str, str]:
    return {"status": status, "detail": detail}


def build_evidence_triad(
    *,
    bytes_verdict: str,
    manifest_hash_ok: bool | None,
    merkle_ok: bool | None,
    signature_verdict: str,
    witness_valid: int,
    witness_invalid: int,
    witness_threshold: int,
    temporal_status: str,
    tip_state: str,
    registry_present: bool,
    residual_count: int,
    tsa_status: str = "absent",
    rekor_status: str = "absent",
    dup_commit_status: str = "absent",
) -> dict[str, Any]:
    """Per-rail triad for honesty reports (machine-checkable)."""

    if bytes_verdict == VERIFY_OK:
        bytes_rail = _rail(SATISFIED, "content digest matches")
    elif bytes_verdict == VERIFY_MISMATCH:
        bytes_rail = _rail(CONTRADICTED, "content digest mismatch")
    else:
        bytes_rail = _rail(UNAVAILABLE, "content bytes missing or unverifiable")

    if manifest_hash_ok is True:
        mh = _rail(SATISFIED, "manifest_sha256 matches canonical body")
    elif manifest_hash_ok is False:
        mh = _rail(CONTRADICTED, "manifest_sha256 mismatch")
    else:
        mh = _rail(UNAVAILABLE, "no manifest_sha256 recorded")

    if merkle_ok is True:
        merkle = _rail(SATISFIED, "files_merkle_root matches")
    elif merkle_ok is False:
        merkle = _rail(CONTRADICTED, "files_merkle_root mismatch")
    else:
        merkle = _rail(UNAVAILABLE, "no files_merkle_root (single-file or unset)")

    if signature_verdict == SIG_VALID:
        sig = _rail(SATISFIED, "local Ed25519 valid")
    elif signature_verdict == SIG_INVALID:
        sig = _rail(CONTRADICTED, "local Ed25519 invalid")
    elif signature_verdict == SIG_NONE:
        sig = _rail(UNAVAILABLE, "cryptography unavailable — cannot check signature")
    else:
        sig = _rail(UNAVAILABLE, "unsigned pack")

    if witness_invalid > 0:
        wit = _rail(CONTRADICTED, f"invalid witness signatures={witness_invalid}")
    elif witness_threshold > 0 and witness_valid >= witness_threshold:
        wit = _rail(
            SATISFIED,
            f"witness quorum {witness_valid}/{witness_threshold} distinct keys",
        )
    elif witness_valid > 0:
        if witness_threshold > 0:
            wit = _rail(
                UNAVAILABLE,
                f"witnesses={witness_valid} below threshold={witness_threshold}",
            )
        else:
            wit = _rail(SATISFIED, f"witnesses valid={witness_valid} (no threshold set)")
    else:
        wit = _rail(UNAVAILABLE, "no witness signatures")

    if temporal_status == TEMPORAL_ANCHORED:
        ots = _rail(SATISFIED, "OTS Bitcoin-attested path present")
    elif temporal_status == TEMPORAL_PENDING:
        ots = _rail(SATISFIED, "OTS pending calendar (not yet Bitcoin-anchored)")
    elif temporal_status == TEMPORAL_REFUSED:
        ots = _rail(CONTRADICTED, "OTS/temporal refused")
    else:
        ots = _rail(UNAVAILABLE, "no OTS rail")

    if tip_state == "quorum":
        tip = _rail(SATISFIED, "DUP tip 2-of-3 (or configured) quorum")
    elif tip_state == "observed":
        tip = _rail(SATISFIED, "DUP tip single-node observation")
    elif tip_state == "conflict":
        tip = _rail(CONTRADICTED, "DUP tip observations disagree")
    else:
        tip = _rail(UNAVAILABLE, "no DUP tip bind")

    if registry_present:
        reg = _rail(SATISFIED, "local registry event recorded")
    else:
        reg = _rail(UNAVAILABLE, "no registry event on this pack")

    if residual_count > 0:
        ras = _rail(
            SATISFIED,
            f"Residual Attack Surface emitted ({residual_count}) — honesty complete",
        )
    else:
        ras = _rail(CONTRADICTED, "empty residual surface would paint false certainty")

    def _opt_rail(label: str, status: str) -> dict[str, str]:
        s = (status or "absent").lower()
        if s in (
            "satisfied",
            "submitted",
            "submitted_unverified",
            "accepted",
            "included",
            "confirmed_depth",
            "finalized",
            "mempool_pending",
            "local_receipt_present",
        ):
            # submitted / local receipt / mempool without block stay honest — not finality
            if s in ("submitted", "submitted_unverified", "local_receipt_present"):
                return _rail(SATISFIED, f"{label} receipt present ({s}); inclusion/finality not claimed")
            if s == "mempool_pending":
                return _rail(SATISFIED, f"{label} mempool_pending (not block inclusion)")
            if s == "included":
                return _rail(SATISFIED, f"{label} included in local block view (finality not_claimed)")
            if s == "confirmed_depth":
                return _rail(
                    SATISFIED,
                    f"{label} confirmed_depth under tip (finality not_claimed)",
                )
            if s == "finalized":
                return _rail(
                    SATISFIED,
                    f"{label} finalized via L1 quorum_live (not authorship/PASS)",
                )
            return _rail(SATISFIED, f"{label} {s}")
        if s in ("contradicted", "refused", "invalid"):
            return _rail(CONTRADICTED, f"{label} {s}")
        if s in ("unavailable",):
            return _rail(UNAVAILABLE, f"{label} unavailable")
        return _rail(UNAVAILABLE, f"{label} absent")

    tsa = _opt_rail("RFC3161 TSA", tsa_status)
    rekor = _opt_rail("Rekor", rekor_status)
    dcommit = _opt_rail("DUP commit", dup_commit_status)

    rails = {
        "bytes": bytes_rail,
        "manifest_hash": mh,
        "merkle": merkle,
        "signature": sig,
        "witness": wit,
        "ots": ots,
        "dup_tip": tip,
        "registry": reg,
        "rfc3161_tsa": tsa,
        "rekor": rekor,
        "dup_commit": dcommit,
        "attack_surface": ras,
    }
    counts = {SATISFIED: 0, CONTRADICTED: 0, UNAVAILABLE: 0}
    for r in rails.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {
        "schema": "proofpack.evidence_triad.v1",
        "note": (
            "satisfied!=authentic. contradicted!=unavailable. "
            "Borrowed from attestation-verifier practice; ProofPack keeps the distinction."
        ),
        "counts": counts,
        "rails": rails,
    }
