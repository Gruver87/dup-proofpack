"""Named claim/step presets — still self-assertions (kind=claim)."""

from __future__ import annotations

PRESETS: dict[str, dict[str, list[str]]] = {
    "agent": {
        "claims": [
            "kind=agent-output",
            "claim_type=self-assertion",
            "evidence=local-seal-only",
        ],
        "steps": [
            "sealed agent/transcript bytes locally",
            "claims are not proof of model identity",
        ],
    },
    "transcript": {
        "claims": [
            "kind=chat-transcript",
            "claim_type=self-assertion",
        ],
        "steps": [
            "sealed transcript text",
        ],
    },
    "local": {
        "claims": [
            "origin=local",
            "claim_type=self-assertion",
        ],
        "steps": [
            "produced and sealed offline",
        ],
    },
}


def apply_preset(
    name: str,
    *,
    claims: list[str] | None = None,
    steps: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    key = name.strip().lower()
    if key not in PRESETS:
        known = ", ".join(sorted(PRESETS))
        raise ValueError(f"unknown preset {name!r}; known: {known}")
    base = PRESETS[key]
    out_claims = list(base["claims"]) + list(claims or [])
    out_steps = list(base["steps"]) + list(steps or [])
    return out_claims, out_steps


def list_presets() -> list[str]:
    return sorted(PRESETS)
