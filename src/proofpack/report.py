"""Honest verify ladder: evidence class + trust_assumptions + proves/does_not_prove."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from proofpack import (
    EVIDENCE_HASH_ONLY,
    EVIDENCE_SIGNED_LOCAL,
    EVIDENCE_SIGNED_WITNESS,
    SIG_INVALID,
    SIG_NONE,
    SIG_UNSIGNED,
    SIG_VALID,
    TEMPORAL_ANCHORED,
    TEMPORAL_PENDING,
    TEMPORAL_UNANCHORED,
    VERIFY_OK,
)
from proofpack.attack_surface import (
    AttackSurface,
    build_attack_surface,
    compare_snapshot,
)
from proofpack.evidence import (
    CONTRADICTED,
    SATISFIED,
    UNAVAILABLE,
    build_evidence_triad,
)
from proofpack.manifest import compute_manifest_sha256
from proofpack.merkle import merkle_root_hex
from proofpack.registry_proof import verify_pack_inclusion
from proofpack.sign import verify_signature, verify_witnesses
from proofpack.temporal import assess_clock_vs_anchor, load_temporal
from proofpack.verify import VerifyResult

PROVES_HASH_OK = "content bytes match sealed content_sha256 (integrity since seal)"
PROVES_MANIFEST_HASH = "canonical manifest body matches recorded manifest_sha256"
PROVES_LOCAL_SIG = "local Ed25519 key signed the canonical manifest body"
PROVES_WITNESS = "at least one witness key signed the canonical manifest body"
PROVES_MERKLE = "files_merkle_root matches recomputed Merkle root over files[]"

DOES_NOT = [
    "authorship or identity of a human",
    "that content is authentic / truthful / non-AI",
    "PASS / mainnet / audit readiness",
    "trust in the claim key=value statements",
    "that a missing source file still exists unchanged on another machine (without embed)",
    "that capture of an agent run was complete (unless gaps/close are explicit and checked)",
    "that sealed_at clock claim equals real-world time (without OTS/Bitcoin attestation)",
]

TRUST_ASSUMPTIONS = {
    "independent_witness_required": False,
    "full_chain_rewrite_by_local_key_possible": True,
    "journal_is_self_reported": True,
    "capture_completeness": "unknown_unless_gaps_and_close",
    "session_freshness_verified": False,
    "byzantine_operator_defended": False,
}


@dataclass
class HonestyReport:
    bytes_verdict: str
    signature_verdict: str
    witness_verdict: str
    manifest_hash_ok: bool | None
    merkle_ok: bool | None
    evidence_class: str
    claims_kind: str
    claim_count: int
    gap_count: int
    session_closed: bool
    proves: list[str] = field(default_factory=list)
    does_not_prove: list[str] = field(default_factory=list)
    trust_assumptions: dict[str, Any] = field(default_factory=dict)
    note: str = ""
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    manifest_status: str | None = None
    embedded: bool = False
    scope_dishonest: bool = False
    temporal_status: str = TEMPORAL_UNANCHORED
    temporal: dict[str, Any] = field(default_factory=dict)
    still_attackable: list[dict[str, Any]] = field(default_factory=list)
    rail_matrix: dict[str, Any] = field(default_factory=dict)
    attack_surface_sha256: str | None = None
    residual_count: int = 0
    evidence_triad: dict[str, Any] = field(default_factory=dict)
    registry_inclusion: dict[str, Any] = field(default_factory=dict)
    witness_quorum: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _evidence_class(sig_v: str, witness_ok: bool) -> str:
    if witness_ok and sig_v == SIG_VALID:
        return EVIDENCE_SIGNED_WITNESS
    if witness_ok:
        return EVIDENCE_SIGNED_WITNESS
    if sig_v == SIG_VALID:
        return EVIDENCE_SIGNED_LOCAL
    return EVIDENCE_HASH_ONLY


def build_honesty_report(
    result: VerifyResult,
    *,
    witness_threshold: int = 0,
    witness_authorized: set[str] | None = None,
) -> HonestyReport:
    m = result.manifest
    sig_v = verify_signature(m)
    wit = verify_witnesses(
        m, threshold=witness_threshold, authorized=witness_authorized
    )
    witness_ok = bool(wit.get("quorum_ok") and wit.get("valid", 0) > 0) or (
        witness_threshold <= 0 and bool(wit.get("ok") and wit.get("valid", 0) > 0)
    )
    if witness_threshold > 0:
        witness_ok = bool(wit.get("quorum_ok"))
    witness_verdict = str(wit.get("verdict") or SIG_UNSIGNED)

    mh_ok: bool | None = None
    if m.manifest_sha256:
        mh_ok = compute_manifest_sha256(m).lower() == m.manifest_sha256.lower()

    merkle_ok: bool | None = None
    if m.files_merkle_root:
        recomputed = merkle_root_hex(m.files)
        merkle_ok = bool(recomputed and recomputed.lower() == m.files_merkle_root.lower())

    proves: list[str] = []
    does_not: list[str] = list(DOES_NOT)
    if result.verdict == VERIFY_OK:
        proves.append(PROVES_HASH_OK)
    if mh_ok is True:
        proves.append(PROVES_MANIFEST_HASH)
    if sig_v == SIG_VALID:
        proves.append(PROVES_LOCAL_SIG)
    if witness_ok:
        proves.append(PROVES_WITNESS)
    if merkle_ok is True:
        proves.append(PROVES_MERKLE)

    note_parts = [result.note]
    if mh_ok is False:
        note_parts.append("manifest_sha256 mismatch — manifest body was altered")
    if merkle_ok is False:
        note_parts.append("files_merkle_root mismatch")
    if sig_v == SIG_INVALID:
        note_parts.append("local signature invalid")
    elif sig_v == SIG_UNSIGNED:
        note_parts.append("no local signature (unsigned pack)")
    elif sig_v == SIG_NONE:
        note_parts.append("signature present but cryptography not installed — cannot check")
    if m.gaps:
        note_parts.append(f"{len(m.gaps)} explicit coverage gap(s)")
    if not m.session_closed:
        note_parts.append("session_closed=false — endpoint of run unproven")

    claims_complete = any(
        c.key == "capture" and c.value.lower() in {"complete", "full"} for c in m.claims
    )
    scope_dishonest = bool(claims_complete and not m.session_closed)
    if scope_dishonest:
        note_parts.append(
            "scope dishonest: claim capture=complete/full without session_closed"
        )

    pack_dir = result.pack_manifest.parent
    temporal = load_temporal(pack_dir)
    temporal_status = temporal.anchor_status if temporal else TEMPORAL_UNANCHORED
    temporal_dict = temporal.to_dict() if temporal else {}
    if temporal:
        if temporal.anchor_status == TEMPORAL_ANCHORED:
            proves.append(
                "OpenTimestamps path includes Bitcoin attestation (existence-by-time of commitment)"
            )
        elif temporal.anchor_status == TEMPORAL_PENDING:
            note_parts.append("OTS pending Bitcoin confirmation")
        if temporal.dup_tip and temporal.dup_tip.tip_hash:
            proves.append(
                "DUP tip was observed at seal/anchor time (machine observation only)"
            )
        clock_note = assess_clock_vs_anchor(temporal)
        if clock_note:
            note_parts.append(clock_note)
        if temporal.registry_event_sha256:
            note_parts.append("registered in local anti-backdate seal registry")

    ta = dict(TRUST_ASSUMPTIONS)
    ta["sealed_at_is_clock_claim_only"] = True
    ta["ots_external_time"] = temporal_status in (TEMPORAL_PENDING, TEMPORAL_ANCHORED)
    ta["ots_bitcoind_verified"] = False

    evidence = _evidence_class(sig_v, witness_ok)
    from proofpack.key_lifecycle import inspect_key_status

    key_rail = inspect_key_status(m)
    key_st = str(key_rail.get("status") or "")
    surface: AttackSurface = build_attack_surface(
        m,
        evidence_class=evidence,
        temporal=temporal,
        key_status=key_st,
    )
    snap_note = compare_snapshot(pack_dir, surface)
    if snap_note:
        note_parts.append(snap_note)
    ta["residual_attack_surface_sealed"] = True
    ta["byzantine_operator_defended"] = evidence == EVIDENCE_SIGNED_WITNESS and (
        temporal_status in (TEMPORAL_PENDING, TEMPORAL_ANCHORED)
    )
    ta["witness_threshold"] = witness_threshold
    ta["witness_quorum_ok"] = bool(wit.get("quorum_ok"))

    tip_state = str(surface.rail_matrix.get("dup_tip") or "absent")
    inclusion = verify_pack_inclusion(pack_dir)
    if inclusion.get("status") == "contradicted":
        note_parts.append(f"registry inclusion contradicted: {inclusion.get('error')}")
    elif inclusion.get("status") == "satisfied":
        proves.append("local registry Merkle inclusion path recomputes (offline)")

    tsa_st = "absent"
    rekor_st = "absent"
    dcommit_st = "absent"
    if temporal and temporal.tsa:
        tsa_st = str(temporal.tsa.get("status") or "submitted")
        try:
            from proofpack.anchor_tsa import inspect_tsa

            insp = inspect_tsa(pack_dir)
            if insp.get("status") in ("satisfied", "contradicted", "unavailable"):
                tsa_st = str(insp["status"])
        except Exception:  # noqa: BLE001
            pass
    if temporal and temporal.rekor:
        rekor_st = str(temporal.rekor.get("status") or "submitted")
        try:
            from proofpack.anchor_rekor import inspect_rekor

            insp = inspect_rekor(pack_dir)
            rekor_st = str(insp.get("status") or rekor_st)
        except Exception:  # noqa: BLE001
            pass
    if temporal and temporal.dup_commit:
        dcommit_st = str(temporal.dup_commit.get("status") or "submitted")
        inc = temporal.dup_commit.get("inclusion")
        if isinstance(inc, dict) and inc.get("status"):
            # Live L1 resolve wins over local-file-only inspect
            dcommit_st = str(inc.get("status"))
        else:
            try:
                from proofpack.anchor_dup_commit import inspect_dup_commit

                insp = inspect_dup_commit(pack_dir)
                if insp.get("status"):
                    dcommit_st = str(insp["status"])
            except Exception:  # noqa: BLE001
                pass
        if dcommit_st == "finalized":
            proves.append(
                "L1 FinalityView.quorum_live and tx height under finalized floor "
                "(finalized != authorship != PASS)"
            )
        elif dcommit_st == "confirmed_depth":
            proves.append(
                "L1 tip confirmations met configured depth "
                "(confirmed_depth != finality)"
            )
            does_not.append("BFT/quorum finality of ProofPack tx_ref")
        elif dcommit_st == "included":
            proves.append(
                "L1 node observed tx_ref in a local block/receipt "
                "(included != finality)"
            )
            does_not.append("BFT/quorum finality of ProofPack tx_ref")
        elif dcommit_st == "mempool_pending":
            does_not.append("block inclusion of dup-commit tx_ref (still mempool_pending)")

    ta["rfc3161_tsa_trust_root"] = bool(temporal and temporal.tsa)
    ta["rekor_public_log"] = bool(temporal and temporal.rekor)
    _has_dcommit = bool(temporal and temporal.dup_commit)
    _in_block = dcommit_st in ("included", "confirmed_depth", "finalized")
    _finalized = dcommit_st == "finalized"
    # submission_only is false once live inclusion was observed (still not finality)
    ta["dup_commit_submission_only"] = _has_dcommit and not _in_block
    ta["dup_commit_inclusion_observed"] = _in_block
    ta["dup_commit_confirmed_depth"] = dcommit_st == "confirmed_depth" or _finalized
    ta["dup_commit_finality_claimed"] = _finalized

    triad = build_evidence_triad(
        bytes_verdict=result.verdict,
        manifest_hash_ok=mh_ok,
        merkle_ok=merkle_ok,
        signature_verdict=sig_v,
        witness_valid=int(wit.get("authorized_valid") or wit.get("valid") or 0),
        witness_invalid=int(wit.get("invalid") or 0),
        witness_threshold=witness_threshold,
        temporal_status=temporal_status,
        tip_state=tip_state,
        registry_present=bool(temporal and temporal.registry_event_sha256),
        residual_count=surface.residual_count,
        tsa_status=tsa_st,
        rekor_status=rekor_st,
        dup_commit_status=dcommit_st,
    )
    # Inject key_status into triad (operator-local lifecycle — not CA)
    rails = dict(triad.get("rails") or {})
    rails["key_status"] = dict(key_rail)
    counts = {SATISFIED: 0, CONTRADICTED: 0, UNAVAILABLE: 0}
    for r in rails.values():
        st = str((r or {}).get("status") or UNAVAILABLE)
        if st not in counts:
            st = UNAVAILABLE
        counts[st] = counts.get(st, 0) + 1
    triad = {**triad, "rails": rails, "counts": counts}

    return HonestyReport(
        bytes_verdict=result.verdict,
        signature_verdict=sig_v,
        witness_verdict=witness_verdict,
        manifest_hash_ok=mh_ok,
        merkle_ok=merkle_ok,
        evidence_class=evidence,
        claims_kind="claim",
        claim_count=len(m.claims),
        gap_count=len(m.gaps),
        session_closed=bool(m.session_closed),
        proves=proves,
        does_not_prove=does_not,
        trust_assumptions=ta,
        note="; ".join(note_parts),
        expected_sha256=result.expected_sha256,
        actual_sha256=result.actual_sha256,
        manifest_status=m.status,
        embedded=bool(m.embedded),
        scope_dishonest=scope_dishonest,
        temporal_status=temporal_status,
        temporal=temporal_dict,
        still_attackable=[t.to_dict() for t in surface.still_attackable],
        rail_matrix=surface.rail_matrix,
        attack_surface_sha256=surface.surface_sha256,
        residual_count=surface.residual_count,
        evidence_triad=triad,
        registry_inclusion=inclusion,
        witness_quorum={
            "threshold": witness_threshold,
            "valid": wit.get("valid"),
            "authorized_valid": wit.get("authorized_valid"),
            "quorum_ok": wit.get("quorum_ok"),
            "verdict": witness_verdict,
        },
    )


def integrity_ok(report: HonestyReport) -> bool:
    """True when content + manifest hash (+ merkle if present) hold; bad sig fails."""
    if report.bytes_verdict != VERIFY_OK:
        return False
    if report.manifest_hash_ok is False:
        return False
    if report.merkle_ok is False:
        return False
    if report.signature_verdict == SIG_INVALID:
        return False
    if report.witness_verdict == SIG_INVALID:
        return False
    if report.scope_dishonest:
        return False
    if report.registry_inclusion.get("status") == "contradicted":
        return False
    thr = int((report.witness_quorum or {}).get("threshold") or 0)
    if thr > 0 and not (report.witness_quorum or {}).get("quorum_ok"):
        return False
    return True
