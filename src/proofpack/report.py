"""Honest verify ladder: what bytes/signature prove vs what claims never prove."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from proofpack import SIG_INVALID, SIG_NONE, SIG_UNSIGNED, SIG_VALID, VERIFY_OK
from proofpack.manifest import compute_manifest_sha256
from proofpack.sign import verify_signature
from proofpack.verify import VerifyResult

PROVES_HASH_OK = "content bytes match sealed content_sha256 (integrity since seal)"
PROVES_MANIFEST_HASH = "canonical manifest body matches recorded manifest_sha256"
PROVES_LOCAL_SIG = "local Ed25519 key signed the canonical manifest body"

DOES_NOT = [
    "authorship or identity of a human",
    "that content is authentic / truthful / non-AI",
    "PASS / mainnet / audit readiness",
    "trust in the claim key=value statements",
    "that a missing source file still exists unchanged on another machine (without embed)",
]


@dataclass
class HonestyReport:
    bytes_verdict: str
    signature_verdict: str
    manifest_hash_ok: bool | None
    claims_kind: str
    claim_count: int
    proves: list[str] = field(default_factory=list)
    does_not_prove: list[str] = field(default_factory=list)
    note: str = ""
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    manifest_status: str | None = None
    embedded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_honesty_report(result: VerifyResult) -> HonestyReport:
    m = result.manifest
    sig_v = verify_signature(m)
    mh_ok: bool | None = None
    if m.manifest_sha256:
        mh_ok = compute_manifest_sha256(m).lower() == m.manifest_sha256.lower()

    proves: list[str] = []
    if result.verdict == VERIFY_OK:
        proves.append(PROVES_HASH_OK)
    if mh_ok is True:
        proves.append(PROVES_MANIFEST_HASH)
    if sig_v == SIG_VALID:
        proves.append(PROVES_LOCAL_SIG)

    note_parts = [result.note]
    if mh_ok is False:
        note_parts.append("manifest_sha256 mismatch — manifest body was altered")
    if sig_v == SIG_INVALID:
        note_parts.append("local signature invalid")
    elif sig_v == SIG_UNSIGNED:
        note_parts.append("no local signature (unsigned pack)")
    elif sig_v == SIG_NONE:
        note_parts.append("signature present but cryptography not installed — cannot check")

    return HonestyReport(
        bytes_verdict=result.verdict,
        signature_verdict=sig_v,
        manifest_hash_ok=mh_ok,
        claims_kind="claim",
        claim_count=len(m.claims),
        proves=proves,
        does_not_prove=list(DOES_NOT),
        note="; ".join(note_parts),
        expected_sha256=result.expected_sha256,
        actual_sha256=result.actual_sha256,
        manifest_status=m.status,
        embedded=bool(m.embedded),
    )


def integrity_ok(report: HonestyReport) -> bool:
    """True only when content bytes match. Signature is optional extra."""
    if report.bytes_verdict != VERIFY_OK:
        return False
    if report.manifest_hash_ok is False:
        return False
    if report.signature_verdict == SIG_INVALID:
        return False
    return True
