"""ProofPack manifest schema v1 — honest statuses only."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from proofpack import __version__

SCHEMA = "proofpack.manifest.v1"
Status = Literal["sealed", "incomplete", "refused"]


@dataclass
class Claim:
    """User self-statement — NOT cryptographic proof."""

    key: str
    value: str
    kind: str = "claim"

    def to_dict(self) -> dict[str, str]:
        return {"key": self.key, "value": self.value, "kind": self.kind}


@dataclass
class Step:
    text: str
    at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"text": self.text}
        if self.at:
            d["at"] = self.at
        return d


@dataclass
class Manifest:
    schema: str = SCHEMA
    tool_version: str = __version__
    status: Status = "incomplete"
    content_sha256: str | None = None
    size_bytes: int | None = None
    source_path: str | None = None
    sealed_at: str | None = None
    claims: list[Claim] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    note: str = (
        "sealed = content hash recorded at seal time. "
        "claims are self-statements, not proof of authenticity. "
        "Not C2PA. Not human-made attestation."
    )
    refuse_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "tool_version": self.tool_version,
            "status": self.status,
            "content_sha256": self.content_sha256,
            "size_bytes": self.size_bytes,
            "source_path": self.source_path,
            "sealed_at": self.sealed_at,
            "claims": [c.to_dict() for c in self.claims],
            "steps": [s.to_dict() for s in self.steps],
            "note": self.note,
            "refuse_reason": self.refuse_reason,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent) + "\n"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_claim(raw: str) -> Claim:
    if "=" not in raw:
        raise ValueError(f"claim must be key=value, got {raw!r}")
    key, value = raw.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key:
        raise ValueError("claim key empty")
    return Claim(key=key, value=value)


def load_manifest(path: Path) -> Manifest:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    claims = [
        Claim(key=str(c.get("key", "")), value=str(c.get("value", "")), kind=str(c.get("kind", "claim")))
        for c in (data.get("claims") or [])
        if isinstance(c, dict)
    ]
    steps = [
        Step(text=str(s.get("text", "")), at=s.get("at"))
        for s in (data.get("steps") or [])
        if isinstance(s, dict) and s.get("text")
    ]
    status = data.get("status") or "incomplete"
    if status not in ("sealed", "incomplete", "refused"):
        status = "incomplete"
    return Manifest(
        schema=str(data.get("schema") or SCHEMA),
        tool_version=str(data.get("tool_version") or ""),
        status=status,  # type: ignore[arg-type]
        content_sha256=data.get("content_sha256"),
        size_bytes=data.get("size_bytes"),
        source_path=data.get("source_path"),
        sealed_at=data.get("sealed_at"),
        claims=claims,
        steps=steps,
        note=str(data.get("note") or Manifest().note),
        refuse_reason=data.get("refuse_reason"),
    )


def write_manifest(path: Path, manifest: Manifest) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(manifest.to_json(), encoding="utf-8")
