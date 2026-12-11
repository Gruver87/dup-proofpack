"""Seal profiles — local vs hybrid (external required)."""

from __future__ import annotations

PROFILE_LOCAL = "local"
PROFILE_HYBRID = "hybrid"

PROFILES = (PROFILE_LOCAL, PROFILE_HYBRID)


def normalize_profile(name: str | None) -> str:
    p = (name or PROFILE_LOCAL).strip().lower()
    if p not in PROFILES:
        known = ", ".join(PROFILES)
        raise ValueError(f"unknown profile {name!r}; known: {known}")
    return p
