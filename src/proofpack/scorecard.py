"""Fail-closed Rail Scorecard — operator map of residual lies (not a green score).

Peers (C2PA Inspect / gh attestation / SLSA verifier) sell "valid".
ProofPack scorecard sells the map of rails after any combination of seals:
satisfied | contradicted | unavailable + still_attackable[].

Forbidden keys (refuse if ever emitted): pass, ready, score_percent, score, grade.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from proofpack import __version__
from proofpack.evidence import CONTRADICTED, SATISFIED, UNAVAILABLE
from proofpack.paths import find_pack_manifest
from proofpack.release_honesty import (
    DEFAULT_REPO,
    DEFAULT_SIGNER_WORKFLOW,
    PREDICATE_TYPE,
)
from proofpack.verify import VerifyError
from proofpack.verify_online import VERIFY_MODE_OFFLINE, verify_pack_modes

SCHEMA = "proofpack.rail_scorecard.v1"

FORBIDDEN_KEYS = frozenset(
    {
        "pass",
        "ready",
        "score",
        "score_percent",
        "grade",
        "authentic",
        "mainnet_ready",
        "soak_pass",
    }
)


class ScorecardError(Exception):
    pass


def _assert_no_forbidden(obj: Any, path: str = "$") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            if lk in FORBIDDEN_KEYS:
                raise ScorecardError(
                    f"forbidden honesty key {k!r} at {path} — "
                    "scorecard never emits pass/ready/score"
                )
            _assert_no_forbidden(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _assert_no_forbidden(item, f"{path}[{i}]")


def _rail(status: str, detail: str = "") -> dict[str, str]:
    return {"status": status, "detail": detail}


def inspect_release_honesty_artifact(
    artifact: Path,
    *,
    repo: str = DEFAULT_REPO,
    signer_workflow: str = DEFAULT_SIGNER_WORKFLOW,
    predicate_type: str = PREDICATE_TYPE,
    timeout_sec: float = 120.0,
) -> dict[str, str]:
    """Map GitHub OIDC Release Honesty verify into a triad rail (optional)."""
    if not artifact.is_file():
        return _rail(CONTRADICTED, f"release artifact missing: {artifact}")
    gh = shutil.which("gh")
    if not gh:
        return _rail(
            UNAVAILABLE,
            "gh CLI not installed — cannot check Release Honesty OIDC attest",
        )
    cmd = [
        gh,
        "attestation",
        "verify",
        str(artifact.resolve()),
        "--repo",
        repo,
        "--signer-workflow",
        signer_workflow,
        "--predicate-type",
        predicate_type,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _rail(UNAVAILABLE, "gh attestation verify timed out")
    except OSError as exc:
        return _rail(UNAVAILABLE, f"gh attestation verify failed to start: {exc}")
    if proc.returncode == 0:
        return _rail(
            SATISFIED,
            "Release Honesty OIDC attest verified "
            "(digest↔workflow only — not pack seal / not L1 / not PASS)",
        )
    err = (proc.stderr or proc.stdout or "").strip().replace("\n", " ")[:240]
    return _rail(
        CONTRADICTED,
        f"Release Honesty verify failed rc={proc.returncode}: {err or 'no detail'}",
    )


def build_rail_scorecard(
    pack: Path,
    *,
    content_path: Path | None = None,
    mode: str = VERIFY_MODE_OFFLINE,
    tip_quorum: int = 2,
    witness_threshold: int = 0,
    witness_authorized: set[str] | None = None,
    release_artifact: Path | None = None,
    search_roots: list[Path] | None = None,
    lifecycle_path: Path | None = None,
) -> dict[str, Any]:
    """Assemble operator scorecard from existing honesty stack."""
    try:
        man_path = find_pack_manifest(pack)
    except FileNotFoundError as exc:
        raise ScorecardError(str(exc)) from exc

    hybrid = verify_pack_modes(
        pack,
        content_path=content_path,
        mode=mode,
        tip_quorum=tip_quorum,
        witness_threshold=witness_threshold,
        witness_authorized=witness_authorized,
    )
    report = hybrid.offline_report or {}
    triad = dict(report.get("evidence_triad") or {})
    rails = dict(triad.get("rails") or {})

    # Key lifecycle rail (may already be in triad from report — refresh for explicit path)
    from proofpack.key_lifecycle import inspect_key_status
    from proofpack.manifest import load_manifest

    manifest = load_manifest(man_path)
    rails["key_status"] = inspect_key_status(manifest, path=lifecycle_path)

    # Lineage rail
    from proofpack.lineage import LineageError, audit_lineage

    try:
        lineage = audit_lineage(pack, search_roots=search_roots)
        rails["lineage"] = dict(lineage.get("rail") or _rail(UNAVAILABLE, "lineage rail missing"))
    except LineageError as exc:
        lineage = None
        rails["lineage"] = _rail(CONTRADICTED, str(exc))

    if release_artifact is not None:
        rails["release_honesty"] = inspect_release_honesty_artifact(release_artifact)
    else:
        rails["release_honesty"] = _rail(
            UNAVAILABLE,
            "not requested — pass --release-artifact WHEEL/SDIST to check OIDC rail",
        )

    counts = {SATISFIED: 0, CONTRADICTED: 0, UNAVAILABLE: 0}
    for r in rails.values():
        st = str((r or {}).get("status") or UNAVAILABLE)
        if st not in counts:
            st = UNAVAILABLE
        counts[st] = counts.get(st, 0) + 1

    still = list(report.get("still_attackable") or [])
    rail_matrix = dict(report.get("rail_matrix") or {})
    discord = list(rail_matrix.get("discord") or [])

    card: dict[str, Any] = {
        "schema": SCHEMA,
        "tool": "dup-proofpack",
        "tool_version": __version__,
        "pack": str(man_path.parent),
        "manifest_status": report.get("manifest_status"),
        "evidence_class": report.get("evidence_class"),
        "temporal_status": report.get("temporal_status"),
        "verify_mode": hybrid.mode,
        "local_ok": bool(hybrid.local_ok),
        "hybrid_ok": hybrid.hybrid_ok,
        "rail_counts": counts,
        "rails": rails,
        "temporal_discord": discord,
        "lineage_audit": lineage,
        "residual_count": int(report.get("residual_count") or 0),
        "still_attackable": still,
        "attack_surface_sha256": report.get("attack_surface_sha256"),
        "proves": list(report.get("proves") or []),
        "does_not_prove": list(report.get("does_not_prove") or []),
        "trust_assumptions": dict(report.get("trust_assumptions") or {}),
        "registry_inclusion": dict(report.get("registry_inclusion") or {}),
        "witness_quorum": dict(report.get("witness_quorum") or {}),
        "note": (
            "Fail-closed Rail Scorecard — map of rails + residual lies. "
            "Not a score, not PASS, not authentic, not SLSA, not L1 readiness. "
            "Peers sell valid; DUP sells the hole map."
        ),
    }
    if hybrid.online:
        card["online"] = hybrid.online
    _assert_no_forbidden(card)
    return card


def write_rail_scorecard(
    pack: Path,
    out: Path | None = None,
    **kwargs: Any,
) -> tuple[Path, dict[str, Any]]:
    card = build_rail_scorecard(pack, **kwargs)
    man_path = find_pack_manifest(pack)
    dest = out or (man_path.parent / "scorecard.json")
    dest.write_text(
        json.dumps(card, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return dest, card


def format_scorecard_text(card: dict[str, Any]) -> str:
    from proofpack.human_summary import format_scorecard_human

    lines = [
        "=" * 64,
        format_scorecard_human(card),
        f"RAIL SCORECARD  schema={card.get('schema')}",
        f"pack={card.get('pack')}",
        f"evidence_class={card.get('evidence_class')}  "
        f"temporal={card.get('temporal_status')}  mode={card.get('verify_mode')}",
        f"local_ok={card.get('local_ok')} hybrid_ok={card.get('hybrid_ok')}",
    ]
    counts = card.get("rail_counts") or {}
    lines.append(
        f"rails: satisfied={counts.get(SATISFIED, 0)} "
        f"contradicted={counts.get(CONTRADICTED, 0)} "
        f"unavailable={counts.get(UNAVAILABLE, 0)}"
    )
    lines.append("--- rails ---")
    for name, rail in (card.get("rails") or {}).items():
        st = (rail or {}).get("status")
        detail = (rail or {}).get("detail") or ""
        lines.append(f"  [{st}] {name}: {detail}")
    discord = card.get("temporal_discord") or []
    if discord:
        lines.append("--- temporal discord ---")
        for d in discord:
            lines.append(f"  ~ {d}")
    lines.append(
        f"--- still_attackable ({card.get('residual_count', 0)}) ---"
    )
    for t in card.get("still_attackable") or []:
        lines.append(
            f"  ! [{t.get('severity')}] {t.get('id')}: {t.get('adversary_can')}"
        )
    lines.append("--- does not prove (sample) ---")
    for line in (card.get("does_not_prove") or [])[:8]:
        lines.append(f"  - {line}")
    lines.append(str(card.get("note") or ""))
    lines.append("=" * 64)
    return "\n".join(lines)
