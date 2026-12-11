"""Human-readable summaries derived only from honesty payloads.

Never invent rails. Never emit PASS / score / authentic.
JSON / MCP paths stay untouched — this is for console (no --json) only.
"""

from __future__ import annotations

from typing import Any


def _bytes_line(report: dict[str, Any]) -> str:
    verdict = str(report.get("bytes_verdict") or "")
    ev = str(report.get("evidence_class") or "")
    if verdict == "ok":
        if ev == "hash_only":
            return (
                "Bytes match the sealed hash (self-consistent integrity only). "
                "Anyone who can write a local pack could produce this — not authorship. "
                "Next: seal with --sign."
            )
        return (
            "Bytes match the sealed hash "
            "(unchanged since seal — integrity only, not authenticity)."
        )
    if verdict == "mismatch" or "mismatch" in verdict:
        return "Bytes do NOT match the seal (file changed or wrong path)."
    if verdict == "missing" or "missing" in verdict:
        return "Cannot check bytes: content file missing (use --content or --embed at seal)."
    return f"Bytes check: {verdict or 'unknown'}."


def _rail_matrix_str(matrix: Any, key: str) -> str:
    """rail_matrix values are strings (attack_surface.build_rail_matrix), not dicts."""
    if not isinstance(matrix, dict):
        return ""
    val = matrix.get(key)
    if isinstance(val, dict):
        # legacy / mistaken shapes — never treat as authoritative
        return str(val.get("status") or val.get("state") or "")
    return str(val or "")


def _time_line(report: dict[str, Any]) -> str | None:
    temporal = str(report.get("temporal_status") or "")
    matrix = report.get("rail_matrix") or {}
    local_clock = _rail_matrix_str(matrix, "local_clock")
    ots = _rail_matrix_str(matrix, "ots")
    local_only = local_clock in ("present_as_claim", "claim_only_or_absent", "present") and ots in (
        "",
        "unanchored",
        "absent",
        "claim_only_or_absent",
    )
    if temporal in ("unanchored", "") or local_only:
        if temporal == "anchored":
            return None
        return (
            "Time: only a local PC clock claim is present — an adversary can still "
            "argue about when this was sealed. Next: proofpack seal … --anchor-ots "
            "(or --profile hybrid)."
        )
    if temporal == "pending":
        return (
            "Time: external stamp submitted but not yet confirmed. "
            "Next: proofpack anchor-upgrade after confirmation."
        )
    if temporal == "anchored":
        return "Time: an external temporal rail is present (still not authorship proof)."
    if temporal == "backdate_suspect":
        return (
            "Time: clock vs anchor discord — treat sealed_at as suspect. "
            "Reconcile OTS/tip; do not trust the local clock alone."
        )
    if temporal == "refused":
        return (
            "Time: external temporal rail refused (network/policy fail-closed). "
            "That refuse is honesty — not a silent ok."
        )
    return f"Time rail: {temporal}."


def _sig_line(report: dict[str, Any]) -> str | None:
    sig = str(report.get("signature_verdict") or "")
    ev = str(report.get("evidence_class") or "")
    if sig in ("none", "unsigned", "") and ev == "hash_only":
        return (
            "Signature: none — anyone who can rewrite the pack locally can retell the "
            "story. Next: seal with --sign (and optional witnesses)."
        )
    if sig == "valid":
        return (
            "Signature: local key signed the manifest (proves key possession only — "
            "not who the human was)."
        )
    if sig == "invalid":
        return "Signature: INVALID — treat the pack as contradicted."
    return None


def _threat_lines(still: list[Any], *, limit: int = 6) -> list[str]:
    lines: list[str] = []
    for t in (still or [])[:limit]:
        if not isinstance(t, dict):
            continue
        adv = str(t.get("adversary_can") or t.get("id") or "").strip()
        mid = t.get("mitigated_by")
        if not adv:
            continue
        lines.append(f"  ! {adv}")
        if mid:
            lines.append(f"    Next: {mid}")
    return lines


def format_verify_human(
    report: dict[str, Any],
    *,
    local_ok: bool,
    mode: str,
    hybrid_ok: bool | None,
) -> str:
    """Plain-language block for `proofpack verify` (no --json)."""
    lines = [
        "--- plain language ---",
        _bytes_line(report),
    ]
    tline = _time_line(report)
    if tline:
        lines.append(tline)
    sline = _sig_line(report)
    if sline:
        lines.append(sline)

    still = list(report.get("still_attackable") or [])
    n = int(report.get("residual_count") or len(still))
    lines.append(f"Remaining risks the seal does not close ({n}):")
    threat_lines = _threat_lines(still)
    if threat_lines:
        lines.extend(threat_lines)
    else:
        lines.append("  (none listed — unusual; re-run redteam/scorecard)")

    lines.append(
        f"Integrity flag: local_ok={local_ok} mode={mode} hybrid_ok={hybrid_ok} "
        "(ok = bytes/ladder check, NOT a grade)."
    )
    lines.append(
        "This does not prove authorship, authenticity, or readiness. "
        "Full machine report follows."
    )
    lines.append("--- details ---")
    return "\n".join(lines)


def format_scorecard_human(card: dict[str, Any]) -> str:
    """Lead-in for scorecard text output."""
    counts = card.get("rail_counts") or {}
    if card.get("bytes_verdict"):
        lead = _bytes_line(card)
    else:
        lead = (
            "Hole map across rails (satisfied / contradicted / unavailable). "
            "This is not a score."
        )
    lines = [
        "--- plain language ---",
        lead,
        (
            f"Rails: {counts.get('satisfied', 0)} satisfied, "
            f"{counts.get('contradicted', 0)} contradicted, "
            f"{counts.get('unavailable', 0)} unavailable "
            "(unavailable is honest, not a silent ok)."
        ),
    ]
    tline = _time_line(card)
    if tline:
        lines.append(tline)
    still = list(card.get("still_attackable") or [])
    n = int(card.get("residual_count") or len(still))
    lines.append(f"What an adversary can still assert ({n}):")
    threat_lines = _threat_lines(still)
    if threat_lines:
        lines.extend(threat_lines)
    else:
        lines.append("  (empty residual list would be dishonest after a typical seal)")
    lines.append(
        "contract tip: use `proofpack require PACK --policy …` for operator gates — "
        "contract_met is not PASS."
    )
    lines.append("--- details ---")
    return "\n".join(lines)


def format_redteam_human(surface: dict[str, Any], *, local_ok: bool) -> str:
    n = int(surface.get("residual_count") or 0)
    lines = [
        "--- plain language ---",
        (
            "Residual Attack Surface: after integrity checks, these claims an "
            f"adversary can still make ({n}). Residuals are honesty, not test failures."
        ),
    ]
    if not local_ok:
        lines.append(
            "Warning: local integrity is NOT ok — fix bytes/signature before trusting "
            "any residual list."
        )
    lines.extend(_threat_lines(list(surface.get("still_attackable") or []), limit=8))
    ots = _rail_matrix_str(surface.get("rail_matrix") or {}, "ots")
    if ots in ("", "unanchored", "absent", "claim_only_or_absent", "refused"):
        lines.append(
            "Hint: no confirmed OTS rail — local clock time remains attackable. "
            "Next: --anchor-ots"
        )
    lines.append("--- details ---")
    return "\n".join(lines)
