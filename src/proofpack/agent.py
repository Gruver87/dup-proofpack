"""Structured agent claim helpers — still kind=claim, never proof."""

from __future__ import annotations

from proofpack.hashutil import sha256_text


def structured_agent_claims(
    *,
    prompt: str | None = None,
    response: str | None = None,
    tool_trace: str | None = None,
    session_id: str | None = None,
    model: str | None = None,
) -> list[str]:
    claims: list[str] = [
        "kind=agent-output",
        "claim_type=self-assertion",
        "evidence=local-seal-only",
    ]
    if session_id:
        claims.append(f"session_id={session_id}")
    if model:
        claims.append(f"model={model}")
    if prompt is not None:
        claims.append(f"prompt_sha256={sha256_text(prompt)[0]}")
    if response is not None:
        claims.append(f"response_sha256={sha256_text(response)[0]}")
    if tool_trace is not None:
        claims.append(f"tool_trace_sha256={sha256_text(tool_trace)[0]}")
    return claims
