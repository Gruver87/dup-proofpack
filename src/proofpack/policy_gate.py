"""Operator Policy Gate — fail-closed contract over rails (not a green score).

Scorecard maps holes. Require asks: did *my* required rails come back satisfied?
Output never contains pass/ready/score — only required/failed/met + triad snapshot.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from proofpack.evidence import SATISFIED, UNAVAILABLE
from proofpack.scorecard import FORBIDDEN_KEYS, ScorecardError, _assert_no_forbidden, build_rail_scorecard

POLICY_SCHEMA = "proofpack.operator_policy.v1"
RESULT_SCHEMA = "proofpack.policy_result.v1"

KNOWN_RAILS = frozenset(
    {
        "bytes",
        "manifest_hash",
        "merkle",
        "signature",
        "witness",
        "ots",
        "dup_tip",
        "registry",
        "rfc3161_tsa",
        "rekor",
        "dup_commit",
        "attack_surface",
        "release_honesty",
        "key_status",
        "lineage",
    }
)


class PolicyGateError(Exception):
    pass


def normalize_operator_policy(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate operator_policy.v1 and require explicit quorum thresholds when needed."""
    if not isinstance(raw, dict):
        raise PolicyGateError("refuse: policy must be a JSON object")
    schema = str(raw.get("schema") or POLICY_SCHEMA)
    if schema != POLICY_SCHEMA:
        raise PolicyGateError(
            f"refuse: unsupported policy schema {schema!r} (want {POLICY_SCHEMA})"
        )
    required = raw.get("required_rails")
    if not isinstance(required, list) or not required:
        raise PolicyGateError("refuse: required_rails must be a non-empty list")
    rails: list[str] = []
    for item in required:
        name = str(item).strip()
        if not name:
            continue
        if name not in KNOWN_RAILS:
            raise PolicyGateError(
                f"refuse: unknown rail {name!r} — known: {sorted(KNOWN_RAILS)}"
            )
        if name in FORBIDDEN_KEYS:
            raise PolicyGateError(f"refuse: dishonest rail name {name!r}")
        rails.append(name)
    if not rails:
        raise PolicyGateError("refuse: required_rails empty after normalize")
    # Forbid score-like fields in policy file itself
    for bad in FORBIDDEN_KEYS:
        if bad in {k.lower() for k in raw.keys()}:
            raise PolicyGateError(
                f"refuse: policy must not contain {bad!r} — this is a contract, not a score"
            )

    tip_quorum: int | None = None
    witness_threshold: int | None = None
    if "tip_quorum" in raw and raw.get("tip_quorum") is not None:
        try:
            tip_quorum = int(raw["tip_quorum"])
        except (TypeError, ValueError) as exc:
            raise PolicyGateError("refuse: tip_quorum must be an integer") from exc
    if "witness_threshold" in raw and raw.get("witness_threshold") is not None:
        try:
            witness_threshold = int(raw["witness_threshold"])
        except (TypeError, ValueError) as exc:
            raise PolicyGateError("refuse: witness_threshold must be an integer") from exc

    if "witness" in rails and (witness_threshold is None or witness_threshold < 1):
        raise PolicyGateError(
            "refuse: required_rails includes 'witness' but witness_threshold>=1 is not set "
            "in the policy — default 0 would paint a weak quorum green"
        )
    if "dup_tip" in rails and (tip_quorum is None or tip_quorum < 2):
        raise PolicyGateError(
            "refuse: required_rails includes 'dup_tip' but tip_quorum>=2 is not set "
            "in the policy — hybrid tip honesty needs an explicit quorum"
        )

    out: dict[str, Any] = {
        "schema": POLICY_SCHEMA,
        "required_rails": rails,
        "note": str(
            raw.get("note")
            or "Operator fail-closed contract — unmet rails are holes, not a grade."
        ),
    }
    if tip_quorum is not None:
        out["tip_quorum"] = tip_quorum
    if witness_threshold is not None:
        out["witness_threshold"] = witness_threshold
    return out


def load_operator_policy(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyGateError(f"refuse: cannot load policy {path}: {exc}") from exc
    return normalize_operator_policy(raw)


def evaluate_policy_gate(
    pack: Path,
    policy: dict[str, Any] | Path,
    *,
    content_path: Path | None = None,
    mode: str = "offline",
    tip_quorum: int = 2,
    witness_threshold: int = 0,
    witness_authorized: set[str] | None = None,
    release_artifact: Path | None = None,
    search_roots: list[Path] | None = None,
) -> dict[str, Any]:
    if isinstance(policy, Path):
        policy = load_operator_policy(policy)
    else:
        policy = normalize_operator_policy(policy)
    required = list(policy.get("required_rails") or [])
    eff_tip = int(policy["tip_quorum"]) if "tip_quorum" in policy else tip_quorum
    eff_wit = (
        int(policy["witness_threshold"])
        if "witness_threshold" in policy
        else witness_threshold
    )
    try:
        card = build_rail_scorecard(
            pack,
            content_path=content_path,
            mode=mode,
            tip_quorum=eff_tip,
            witness_threshold=eff_wit,
            witness_authorized=witness_authorized,
            release_artifact=release_artifact,
            search_roots=search_roots,
        )
    except ScorecardError as exc:
        raise PolicyGateError(str(exc)) from exc

    rails = card.get("rails") or {}
    met: list[str] = []
    failed: list[dict[str, str]] = []
    for name in required:
        rail = rails.get(name) or {"status": UNAVAILABLE, "detail": "rail missing from scorecard"}
        st = str(rail.get("status") or UNAVAILABLE)
        if st == SATISFIED:
            met.append(name)
        else:
            failed.append(
                {
                    "rail": name,
                    "status": st,
                    "detail": str(rail.get("detail") or ""),
                }
            )

    result: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "policy_schema": POLICY_SCHEMA,
        "pack": card.get("pack"),
        "required_rails": required,
        "met_rails": met,
        "failed_rails": failed,
        "contract_met": len(failed) == 0,
        "rail_counts": card.get("rail_counts"),
        "rails": rails,
        "temporal_discord": card.get("temporal_discord") or [],
        "still_attackable": card.get("still_attackable") or [],
        "residual_count": card.get("residual_count"),
        "note": (
            "Operator Policy Gate — contract_met means required rails were satisfied. "
            "Not PASS, not authentic, not a score. failed_rails are residual holes."
        ),
        "policy_note": policy.get("note"),
    }
    # contract_met is boolean fact about operator list — not "pass" key
    _assert_no_forbidden(result)
    if "pass" in result or "ready" in result:
        raise PolicyGateError("refuse: forbidden score keys leaked into policy result")
    return result


def format_policy_result_text(result: dict[str, Any]) -> str:
    lines = [
        "=" * 64,
        f"OPERATOR POLICY GATE  schema={result.get('schema')}",
        f"pack={result.get('pack')}",
        f"contract_met={result.get('contract_met')}  "
        f"(required={len(result.get('required_rails') or [])} "
        f"met={len(result.get('met_rails') or [])} "
        f"failed={len(result.get('failed_rails') or [])})",
    ]
    lines.append("--- required ---")
    for name in result.get("required_rails") or []:
        mark = "MET" if name in (result.get("met_rails") or []) else "FAIL"
        lines.append(f"  [{mark}] {name}")
    if result.get("failed_rails"):
        lines.append("--- failed ---")
        for f in result["failed_rails"]:
            lines.append(
                f"  ! {f.get('rail')}: status={f.get('status')} — {f.get('detail')}"
            )
    discord = result.get("temporal_discord") or []
    if discord:
        lines.append("--- temporal discord ---")
        for d in discord:
            lines.append(f"  ~ {d}")
    lines.append(str(result.get("note") or ""))
    lines.append("=" * 64)
    return "\n".join(lines)
