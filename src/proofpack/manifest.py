"""ProofPack manifest schema v1 — fail-closed labels only."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proofpack import STATUS_INCOMPLETE, STATUS_REFUSED, STATUS_SEALED, __version__

SCHEMA = "proofpack.manifest.v1"


@dataclass
class Claim:
    """User/self attestation — NOT cryptographic proof."""

    key: str
    value: str
    kind: str = "claim"


@dataclass
class Step:
    """Optional process note (also a claim unless verified externally)."""

    text: str
    at: str | None = None


@dataclass
class Manifest:
    schema: str = SCHEMA
    tool_version: str = __version__
    status: str = STATUS_INCOMPLETE
    content_sha256: str | None = None
    size_bytes: int | None = None
    source_path: str | None = None
    source_name: str | None = None
    sealed_at: str | None = None
    claims: list[Claim] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    notes: str = (
        "sealed = content hash recorded at sealed_at. "
        "claims/steps are self-assertions, not proof of authorship or non-AI origin. "
        "Never treat this pack as PASS/authentic/human-made."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "tool_version": self.tool_version,
            "status": self.status,
            "content_sha256": self.content_sha256,
            "size_bytes": self.size_bytes,
            "source_path": self.source_path,
            "source_name": self.source_name,
            "sealed_at": self.sealed_at,
            "claims": [asdict(c) for c in self.claims],
            "steps": [asdict(s) for s in self.steps],
            "notes": self.notes,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent) + "\n"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Manifest:
        claims = [
            Claim(
                key=str(c.get("key") or ""),
                value=str(c.get("value") or ""),
                kind=str(c.get("kind") or "claim"),
            )
            for c in (data.get("claims") or [])
            if isinstance(c, dict)
        ]
        steps = [
            Step(text=str(s.get("text") or ""), at=s.get("at"))
            for s in (data.get("steps") or [])
            if isinstance(s, dict)
        ]
        return cls(
            schema=str(data.get("schema") or SCHEMA),
            tool_version=str(data.get("tool_version") or ""),
            status=str(data.get("status") or STATUS_INCOMPLETE),
            content_sha256=data.get("content_sha256"),
            size_bytes=data.get("size_bytes"),
            source_path=data.get("source_path"),
            source_name=data.get("source_name"),
            sealed_at=data.get("sealed_at"),
            claims=claims,
            steps=steps,
            notes=str(data.get("notes") or ""),
        )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_manifest(path: Path) -> Manifest:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    return Manifest.from_dict(data)


def save_manifest(path: Path, manifest: Manifest) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(manifest.to_json(), encoding="utf-8")


def parse_claim(token: str) -> Claim:
    if "=" not in token:
        raise ValueError(f"claim must be key=value, got {token!r}")
    key, value = token.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key:
        raise ValueError("claim key empty")
    return Claim(key=key, value=value, kind="claim")


def ensure_honest_status(status: str) -> str:
    allowed = {STATUS_SEALED, STATUS_INCOMPLETE, STATUS_REFUSED}
    if status not in allowed:
        raise ValueError(f"refused dishonest status {status!r}; allowed={sorted(allowed)}")
    return status
