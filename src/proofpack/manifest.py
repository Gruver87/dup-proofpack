"""ProofPack manifest schema v1 — fail-closed labels only."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proofpack import STATUS_INCOMPLETE, STATUS_REFUSED, STATUS_SEALED, __version__
from proofpack.hashutil import sha256_bytes

SCHEMA = "proofpack.manifest.v1"

HONEST_NOTES = (
    "sealed = content hash recorded at sealed_at. "
    "claims/steps are self-assertions, not proof of authorship or non-AI origin. "
    "manifest_sha256 covers the canonical manifest body (excludes itself + signature). "
    "Local signature (if any) proves only that a local key signed the pack — "
    "never PASS/authentic/human-made."
)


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
class FileEntry:
    """One sealed file inside a multi-file / batch pack."""

    name: str
    sha256: str
    size_bytes: int


@dataclass
class SignatureBlock:
    """Optional local signature over canonical manifest bytes."""

    alg: str
    public_key_hex: str
    signature_hex: str
    note: str = (
        "Local key signature of canonical manifest bytes. "
        "Proves key possession only — not authorship, not authentic, not human-made."
    )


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
    embedded: bool = False
    files: list[FileEntry] = field(default_factory=list)
    manifest_sha256: str | None = None
    signature: SignatureBlock | None = None
    notes: str = HONEST_NOTES

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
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
            "embedded": self.embedded,
            "files": [asdict(f) for f in self.files],
            "manifest_sha256": self.manifest_sha256,
            "notes": self.notes,
        }
        if self.signature is not None:
            d["signature"] = asdict(self.signature)
        else:
            d["signature"] = None
        return d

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
        files = [
            FileEntry(
                name=str(f.get("name") or ""),
                sha256=str(f.get("sha256") or ""),
                size_bytes=int(f.get("size_bytes") or 0),
            )
            for f in (data.get("files") or [])
            if isinstance(f, dict)
        ]
        sig_raw = data.get("signature")
        signature = None
        if isinstance(sig_raw, dict) and sig_raw.get("signature_hex"):
            signature = SignatureBlock(
                alg=str(sig_raw.get("alg") or "ed25519"),
                public_key_hex=str(sig_raw.get("public_key_hex") or ""),
                signature_hex=str(sig_raw.get("signature_hex") or ""),
                note=str(sig_raw.get("note") or SignatureBlock.__dataclass_fields__["note"].default),
            )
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
            embedded=bool(data.get("embedded", False)),
            files=files,
            manifest_sha256=data.get("manifest_sha256"),
            signature=signature,
            notes=str(data.get("notes") or HONEST_NOTES),
        )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_bytes(manifest: Manifest) -> bytes:
    """Stable JSON for hashing/signing — excludes manifest_sha256 and signature."""
    d = manifest.to_dict()
    d.pop("manifest_sha256", None)
    d.pop("signature", None)
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def compute_manifest_sha256(manifest: Manifest) -> str:
    return sha256_bytes(canonical_bytes(manifest))


def finalize_manifest(manifest: Manifest) -> Manifest:
    """Fill manifest_sha256 after all other fields are set (signature applied separately)."""
    manifest.manifest_sha256 = compute_manifest_sha256(manifest)
    return manifest


def load_manifest(path: Path) -> Manifest:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    return Manifest.from_dict(data)


def save_manifest(path: Path, manifest: Manifest) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not manifest.manifest_sha256:
        finalize_manifest(manifest)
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
