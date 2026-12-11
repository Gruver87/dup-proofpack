"""Fail-closed claim/step policy — refuse dishonest vocabulary."""

from __future__ import annotations

import re
from typing import Iterable

# Words/phrases that paint green without evidence — refuse in claims/steps/keys/values.
_FORBIDDEN = re.compile(
    r"(?i)\b("
    r"PASS|PASSED|authentic|authenticated|human[-_ ]?made|human[-_ ]?written|"
    r"not[-_ ]?ai|verified[-_ ]?human|real[-_ ]?person|mainnet[-_ ]?ready|"
    r"audit[-_ ]?passed|guaranteed[-_ ]?true|proof[-_ ]?of[-_ ]?authorship"
    r")\b"
)


class PolicyError(Exception):
    """Dishonest claim/step refused."""


def find_forbidden(text: str) -> str | None:
    m = _FORBIDDEN.search(text or "")
    return m.group(0) if m else None


def check_claim_token(token: str) -> None:
    bad = find_forbidden(token)
    if bad:
        raise PolicyError(
            f"refuse dishonest claim vocabulary {bad!r} in {token!r}; "
            "claims cannot assert PASS/authentic/human-made"
        )


def check_step_text(text: str) -> None:
    bad = find_forbidden(text)
    if bad:
        raise PolicyError(
            f"refuse dishonest step vocabulary {bad!r} in {text!r}"
        )


def check_claims_and_steps(
    claims: Iterable[str] | None,
    steps: Iterable[str] | None,
) -> None:
    for c in claims or []:
        check_claim_token(str(c))
    for s in steps or []:
        check_step_text(str(s))


def policy_check_payload(
    claims: list[str] | None = None,
    steps: list[str] | None = None,
) -> dict:
    try:
        check_claims_and_steps(claims, steps)
        return {"ok": True, "refused": False, "note": "claims/steps pass honesty policy"}
    except PolicyError as exc:
        return {"ok": False, "refused": True, "error": str(exc)}
