"""Residual Attack Surface (RAS) — DUP фишка, not a peer clone.

Peers (C2PA / OTS / Sigstore / minisign) emit positive success: valid / stamped / signed.
ProofPack after a *green* verify still emits a deterministic machine-checkable list of
what an adversary can still truthfully assert. Green without residual surface is dishonest.

- still_attackable[] ranked by severity
- rail_matrix: local_clock / registry / ots / dup_tip presence + discord notes
- Recomputed on every verify (stored attack_surface.json is a snapshot, never trusted alone)
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from proofpack import (
    EVIDENCE_HASH_ONLY,
    EVIDENCE_SIGNED_LOCAL,
    EVIDENCE_SIGNED_WITNESS,
    TEMPORAL_ANCHORED,
    TEMPORAL_PENDING,
    TEMPORAL_UNANCHORED,
)
from proofpack.hashutil import sha256_bytes
from proofpack.manifest import Manifest
from proofpack.temporal import TemporalState, assess_clock_vs_anchor

ATTACK_SURFACE_FILE = "attack_surface.json"
SCHEMA = "proofpack.attack_surface.v1"

SEVERITY_ORDER = ("identity", "structural", "temporal", "operational")


@dataclass
class ResidualThreat:
    id: str
    severity: str
    adversary_can: str
    because: str
    mitigated_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AttackSurface:
    schema: str = SCHEMA
    residual_count: int = 0
    still_attackable: list[ResidualThreat] = field(default_factory=list)
    rail_matrix: dict[str, Any] = field(default_factory=dict)
    surface_sha256: str = ""
    note: str = (
        "Residual Attack Surface after integrity checks. "
        "Not a failure list — a fail-closed map of remaining lies an adversary can still tell. "
        "C2PA/OTS/Sigstore do not seal this; ProofPack does."
    )

    def to_dict(self) -> dict[str, Any]:
        d = {
            "schema": self.schema,
            "residual_count": self.residual_count,
            "still_attackable": [t.to_dict() for t in self.still_attackable],
            "rail_matrix": self.rail_matrix,
            "surface_sha256": self.surface_sha256,
            "note": self.note,
        }
        return d


def _severity_rank(sev: str) -> int:
    try:
        return SEVERITY_ORDER.index(sev)
    except ValueError:
        return 99


def _canonical_sha(surface: AttackSurface) -> str:
    body = {
        "schema": surface.schema,
        "still_attackable": [t.to_dict() for t in surface.still_attackable],
        "rail_matrix": surface.rail_matrix,
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return sha256_bytes(raw)


def _add(
    out: list[ResidualThreat],
    *,
    id: str,
    severity: str,
    adversary_can: str,
    because: str,
    mitigated_by: str | None = None,
) -> None:
    out.append(
        ResidualThreat(
            id=id,
            severity=severity,
            adversary_can=adversary_can,
            because=because,
            mitigated_by=mitigated_by,
        )
    )


def build_rail_matrix(temporal: TemporalState | None) -> dict[str, Any]:
    if temporal is None:
        return {
            "local_clock": "claim_only_or_absent",
            "registry": "absent",
            "ots": TEMPORAL_UNANCHORED,
            "dup_tip": "absent",
            "discord": ["no temporal.json — all external rails missing"],
        }
    tip = temporal.dup_tip
    tip_state = "absent"
    if tip and tip.tip_hash:
        if tip.quorum_size >= tip.quorum_required and tip.quorum_required > 1:
            tip_state = "quorum"
        else:
            tip_state = "observed"
    discord: list[str] = []
    clock_note = assess_clock_vs_anchor(temporal)
    if clock_note:
        discord.append(clock_note)
    if temporal.anchor_status == TEMPORAL_UNANCHORED and temporal.sealed_at_claim:
        discord.append("sealed_at is local clock claim with no OTS rail")
    if tip_state == "observed" and tip and tip.quorum_required > 1:
        discord.append(
            f"tip quorum incomplete: {tip.quorum_size}/{tip.quorum_required}"
        )
    if temporal.registry_event_sha256 is None:
        discord.append("no local registry event — cross-machine backdate story open")
    return {
        "local_clock": "present_as_claim" if temporal.sealed_at_claim else "absent",
        "registry": "present" if temporal.registry_event_sha256 else "absent",
        "ots": temporal.anchor_status,
        "dup_tip": tip_state,
        "discord": discord,
        "profile": temporal.profile,
        "hybrid_external_ok": temporal.hybrid_external_ok,
    }


def build_attack_surface(
    manifest: Manifest,
    *,
    evidence_class: str,
    temporal: TemporalState | None = None,
    session_closed: bool | None = None,
    key_status: str | None = None,
) -> AttackSurface:
    """Deterministic residual threats from pack state (never empty)."""
    closed = manifest.session_closed if session_closed is None else session_closed
    threats: list[ResidualThreat] = []
    rails = build_rail_matrix(temporal)

    # Key lifecycle (operator-local burn/revoke — not CA theatre)
    ks = (key_status or "").lower()
    if evidence_class != EVIDENCE_HASH_ONLY and ks in ("", "unavailable"):
        _add(
            threats,
            id="unsigned_revocation_story",
            severity="identity",
            adversary_can="keep using a compromised signing key with no local burn/revoke notice",
            because="key_status unavailable — no key_lifecycle.jsonl check satisfied",
            mitigated_by="proofpack key-burn / key-rotate; scorecard key_status rail",
        )
    elif ks == "contradicted":
        _add(
            threats,
            id="signing_key_burned",
            severity="identity",
            adversary_can="present seals signed by a key the operator already burned locally",
            because="key_status=contradicted — local burn/revoke notice exists for signing pubkey",
            mitigated_by="rotate to a fresh key; refuse packs from burned pubkeys",
        )

    # Identity / key control
    if evidence_class == EVIDENCE_HASH_ONLY:
        _add(
            threats,
            id="no_signature_binding",
            severity="identity",
            adversary_can="swap content+manifest pair as long as hashes are recomputed together",
            because="evidence_class=hash_only — no Ed25519 binding",
            mitigated_by="--sign and/or --witness-key-dir",
        )
    elif evidence_class == EVIDENCE_SIGNED_LOCAL:
        _add(
            threats,
            id="local_key_full_rewrite",
            severity="identity",
            adversary_can="rewrite pack history with the same local signing key",
            because="signed_local — holder of key is not an independent party",
            mitigated_by="independent witness cosign (evidence_class=signed_witness)",
        )
    elif evidence_class == EVIDENCE_SIGNED_WITNESS:
        _add(
            threats,
            id="colluding_witnesses",
            severity="identity",
            adversary_can="still rewrite if local key and all witnesses collude",
            because="witnesses are not a public transparency log",
            mitigated_by="external OTS + hybrid tip quorum + out-of-band key inventory",
        )

    # Claims are never proofs
    _add(
        threats,
        id="claims_are_self_assertions",
        severity="structural",
        adversary_can="assert arbitrary claim key=value without cryptographic binding to truth",
        because="claims are sealed as text, not verified predicates",
        mitigated_by=None,
    )

    if not manifest.embedded:
        _add(
            threats,
            id="source_path_drift",
            severity="structural",
            adversary_can="point verify at a different file with matching hash, or lose the original",
            because="pack does not embed content bytes",
            mitigated_by="--embed",
        )

    if not closed:
        _add(
            threats,
            id="open_session_endpoint",
            severity="structural",
            adversary_can="claim the run is still ongoing or append unsealed steps after the fact",
            because="session_closed=false",
            mitigated_by="--close / proofpack close",
        )

    agentish = any(
        c.key in {"prompt_sha256", "response_sha256", "tool_trace_sha256", "session_id", "model"}
        for c in manifest.claims
    )
    if agentish and not manifest.gaps:
        _add(
            threats,
            id="silent_coverage",
            severity="structural",
            adversary_can="imply a complete agent capture while omitting dropped tools/logs",
            because="agent-like claims present but gaps[] is empty (silence about holes)",
            mitigated_by="--gap CODE=detail for every known hole",
        )

    # Temporal rails
    ots = rails.get("ots") or TEMPORAL_UNANCHORED
    if ots == TEMPORAL_UNANCHORED:
        _add(
            threats,
            id="clock_only_time_story",
            severity="temporal",
            adversary_can="backdate sealed_at on a fresh machine / wipe local registry",
            because="no OpenTimestamps rail",
            mitigated_by="--anchor-ots or --profile hybrid",
        )
    elif ots == TEMPORAL_PENDING:
        _add(
            threats,
            id="calendar_pending_trust",
            severity="temporal",
            adversary_can="dispute time until Bitcoin attestation lands; calendar availability matters",
            because="OTS pending (not anchored)",
            mitigated_by="proofpack anchor-upgrade after confirmation",
        )

    tip_state = rails.get("dup_tip") or "absent"
    if tip_state == "absent":
        _add(
            threats,
            id="no_mesh_tip_observation",
            severity="temporal",
            adversary_can="seal without any DUP mesh context (pure offline story)",
            because="dup_tip rail absent",
            mitigated_by="--bind-dup-tip or --profile hybrid",
        )
    elif tip_state == "observed":
        _add(
            threats,
            id="single_tip_observation",
            severity="temporal",
            adversary_can="rely on one node's /status as if it were quorum truth",
            because="tip observed but not 2-of-3 quorum",
            mitigated_by="--tip-quorum 2 with mesh :18180-18182",
        )

    if rails.get("registry") == "absent":
        _add(
            threats,
            id="registry_absent",
            severity="temporal",
            adversary_can="tell a backdate story that never hits this machine's seal registry",
            because="no registry_event_sha256",
            mitigated_by="default journal/registry on seal (do not disable)",
        )

    for note in rails.get("discord") or []:
        # Stable id from note content (agents must not see shifting rail_discord_N)
        note_s = str(note)
        slug = "".join(ch if ch.isalnum() else "_" for ch in note_s.lower())[:48].strip("_")
        _add(
            threats,
            id=f"rail_discord_{slug or 'note'}",
            severity="temporal",
            adversary_can="exploit disagreement between time rails as ambiguity",
            because=note_s,
            mitigated_by="reconcile clock vs OTS vs tip; prefer anchored + quorum",
        )

    _add(
        threats,
        id="journal_self_reported",
        severity="operational",
        adversary_can="omit or forge local journal events on a compromised host",
        because="journal/registry live on the same operator machine",
        mitigated_by="hybrid external receipts + offline verify of foreign packs",
    )

    # Quorum / inclusion gaps (peers: Witness m-of-n, Rekor inclusion)
    if evidence_class != EVIDENCE_SIGNED_WITNESS:
        _add(
            threats,
            id="no_witness_quorum_policy",
            severity="identity",
            adversary_can="present a pack without m-of-n independent key holders",
            because="no signed_witness evidence_class (threshold policy is verify-time)",
            mitigated_by="multiple --witness-key-dir + verify --witness-threshold N --witness-allowlist",
        )

    if temporal is None or not temporal.tsa:
        _add(
            threats,
            id="no_rfc3161_tsa_rail",
            severity="temporal",
            adversary_can="rely on a single time story (clock/OTS) without a TSA rail that fails differently",
            because="no RFC 3161 receipt",
            mitigated_by="--anchor-tsa / proofpack anchor-tsa (trusts TSA key — not OTS)",
        )
    if temporal is None or not temporal.rekor:
        _add(
            threats,
            id="no_public_transparency_log",
            severity="operational",
            adversary_can="keep the seal invisible to public monitors (local-only story)",
            because="no Rekor entry",
            mitigated_by="--anchor-rekor (optional; dedicated ECDSA key; not Ed25519 seal key)",
        )
    if temporal is None or not temporal.dup_commit:
        _add(
            threats,
            id="no_l1_commit_submission",
            severity="operational",
            adversary_can="never submit commitment.bin to DUP L1 intake",
            because="no dup_commit receipt",
            mitigated_by="PROOFPACK_DUP_COMMIT_URL + --dup-commit (receipt!=finality)",
        )
    else:
        dc = temporal.dup_commit if isinstance(temporal.dup_commit, dict) else {}
        inc = dc.get("inclusion") if isinstance(dc.get("inclusion"), dict) else {}
        st = str(inc.get("status") or dc.get("tx_ref_status") or dc.get("status") or "")
        if st == "finalized":
            _add(
                threats,
                id="finality_not_authorship",
                severity="identity",
                adversary_can="equate L1 quorum finality with authorship or PASS",
                because="finalized proves height under quorum floor only",
                mitigated_by="read proves/does_not_prove; never invent authenticity",
            )
        elif st in ("included", "confirmed_depth"):
            _add(
                threats,
                id="no_l1_finality_quorum",
                severity="operational",
                adversary_can="treat local block inclusion/depth as BFT/quorum finality",
                because=f"status={st}; finality:not_claimed",
                mitigated_by="wait for L1 quorum_live + status=finalized — never invent PASS",
            )
        elif st in ("mempool_pending", "submitted", "local_receipt_present", ""):
            _add(
                threats,
                id="no_l1_block_inclusion",
                severity="operational",
                adversary_can="claim on-chain inclusion from a local receipt or mempool_pending",
                because=f"dup_commit status={st or 'receipt_only'} (not included)",
                mitigated_by="proofpack dup-commit-upgrade (included != finality)",
            )

    threats.sort(key=lambda t: (_severity_rank(t.severity), t.id))
    surface = AttackSurface(
        residual_count=len(threats),
        still_attackable=threats,
        rail_matrix=rails,
    )
    surface.surface_sha256 = _canonical_sha(surface)
    if surface.residual_count < 1:
        # Fail-closed: empty residual after green would paint false certainty
        _add(
            threats,
            id="honesty_engine_failure",
            severity="structural",
            adversary_can="claim zero residual risk (engine bug)",
            because="attack surface builder returned empty — refusing silence",
            mitigated_by="file a ProofPack bug; do not treat pack as complete honesty",
        )
        surface.still_attackable = threats
        surface.residual_count = len(threats)
        surface.surface_sha256 = _canonical_sha(surface)
    return surface


def attack_surface_path(pack_dir: Path) -> Path:
    return pack_dir / ATTACK_SURFACE_FILE


def save_attack_surface(pack_dir: Path, surface: AttackSurface) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    path = attack_surface_path(pack_dir)
    path.write_text(
        json.dumps(surface.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def load_attack_surface(pack_dir: Path) -> dict[str, Any] | None:
    path = attack_surface_path(pack_dir)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def compare_snapshot(pack_dir: Path, live: AttackSurface) -> str | None:
    """Return note if sealed snapshot disagrees with recomputed surface."""
    snap = load_attack_surface(pack_dir)
    if snap is None:
        return "attack_surface.json missing — recomputed live (snapshot not sealed)"
    snap_hash = str(snap.get("surface_sha256") or "")
    if snap_hash and snap_hash.lower() != live.surface_sha256.lower():
        return (
            "attack_surface.json snapshot drift vs live recompute — "
            "trust live residual list, not the file alone"
        )
    return None


def redteam_text(surface: AttackSurface) -> str:
    lines = [
        "ProofPack Residual Attack Surface (not a peer green badge)",
        f"residuals: {surface.residual_count}  surface_sha256: {surface.surface_sha256}",
        f"rails: clock={surface.rail_matrix.get('local_clock')} "
        f"registry={surface.rail_matrix.get('registry')} "
        f"ots={surface.rail_matrix.get('ots')} "
        f"dup_tip={surface.rail_matrix.get('dup_tip')}",
        "",
    ]
    discord = surface.rail_matrix.get("discord") or []
    if discord:
        lines.append("rail discord:")
        for d in discord:
            lines.append(f"  ! {d}")
        lines.append("")
    lines.append("still_attackable:")
    for t in surface.still_attackable:
        lines.append(f"  [{t.severity}] {t.id}")
        lines.append(f"    adversary_can: {t.adversary_can}")
        lines.append(f"    because: {t.because}")
        if t.mitigated_by:
            lines.append(f"    mitigated_by: {t.mitigated_by}")
    lines.append("")
    lines.append(surface.note)
    return "\n".join(lines)
