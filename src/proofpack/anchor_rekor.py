"""Optional public Rekor transparency rail — not required for local/hybrid.

Rekor v2 hashedrekord expects ECDSA P-256. ProofPack local keys are Ed25519;
this rail uses a *dedicated* ECDSA key under the ProofPack key dir so we do not
pretend Ed25519 is accepted. Offline: store TransparencyLogEntry-shaped receipt.

Proves: digest+sig included in public log (when inclusion verifies).
Does not prove: authorship, content truth, Sigstore identity / Fulcio.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from proofpack.hashutil import sha256_bytes
from proofpack.sign import default_key_dir
from proofpack.temporal import ExternalReceipt, TemporalState, load_temporal, save_temporal, utc_now

REKOR_FILE = "rekor_entry.json"
DEFAULT_REKOR_URL = "https://rekor.sigstore.dev/api/v2/log/entries"


class RekorError(Exception):
    pass


def rekor_url() -> str:
    return (os.environ.get("PROOFPACK_REKOR_URL") or DEFAULT_REKOR_URL).rstrip("/")


def _ecdsa_paths(key_dir: Path | None = None) -> tuple[Path, Path]:
    kd = key_dir or default_key_dir()
    return kd / "rekor_ecdsa.pem", kd / "rekor_ecdsa.pub.der"


def ensure_rekor_ecdsa_key(*, key_dir: Path | None = None, force: bool = False) -> dict[str, str]:
    """Create dedicated ECDSA P-256 key for Rekor hashedrekord (not the Ed25519 seal key)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    priv_path, pub_path = _ecdsa_paths(key_dir)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    if priv_path.is_file() and not force:
        pub_der = pub_path.read_bytes() if pub_path.is_file() else b""
        return {
            "private_key_path": str(priv_path),
            "public_key_der_sha256": sha256_bytes(pub_der) if pub_der else "",
            "note": "existing Rekor ECDSA key",
        }
    private = ec.generate_private_key(ec.SECP256R1())
    priv_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_der = private.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(priv_pem)
    try:
        priv_path.chmod(0o600)
    except OSError:
        pass
    pub_path.write_bytes(pub_der)
    return {
        "private_key_path": str(priv_path),
        "public_key_der_sha256": sha256_bytes(pub_der),
        "note": "generated dedicated ECDSA P-256 for Rekor — not Ed25519 seal key",
    }


def _sign_digest(digest32: bytes, *, key_dir: Path | None = None) -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    priv_path, pub_path = _ecdsa_paths(key_dir)
    if not priv_path.is_file():
        ensure_rekor_ecdsa_key(key_dir=key_dir)
    private = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not isinstance(private, ec.EllipticCurvePrivateKey):
        raise RekorError("refuse: rekor key is not ECDSA")
    sig = private.sign(digest32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    pub_der = pub_path.read_bytes()
    if not pub_der:
        pub_der = private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    return sig, pub_der


def build_hashedrekord_request(digest32: bytes, signature: bytes, pub_der: bytes) -> dict[str, Any]:
    return {
        "hashedRekordRequestV002": {
            "digest": base64.b64encode(digest32).decode("ascii"),
            "signature": {
                "content": base64.b64encode(signature).decode("ascii"),
                "verifier": {
                    "publicKey": {"rawBytes": base64.b64encode(pub_der).decode("ascii")},
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                },
            },
        }
    }


def submit_rekor(
    body: dict[str, Any],
    *,
    url: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    endpoint = url or rekor_url()
    raw = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "dup-proofpack-rekor/0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RekorError(f"refuse: Rekor HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RekorError(f"refuse: Rekor network error: {exc}") from exc


def stamp_pack_rekor(
    pack_dir: Path,
    *,
    url: str | None = None,
    key_dir: Path | None = None,
    timeout: float = 30.0,
) -> TemporalState:
    pack_dir = Path(pack_dir)
    temporal = load_temporal(pack_dir)
    if temporal is None or not temporal.commitment_sha256:
        raise RekorError("refuse: pack has no commitment — seal first")
    commit_bin = pack_dir / "commitment.bin"
    if not commit_bin.is_file():
        from proofpack.temporal import write_commitment_bin

        write_commitment_bin(pack_dir, temporal.commitment_sha256)
    digest = commit_bin.read_bytes()
    if len(digest) != 32:
        raise RekorError("refuse: commitment.bin must be 32 bytes")

    ensure_rekor_ecdsa_key(key_dir=key_dir)
    sig, pub = _sign_digest(digest, key_dir=key_dir)
    req_body = build_hashedrekord_request(digest, sig, pub)
    endpoint = url or rekor_url()
    try:
        entry = submit_rekor(req_body, url=endpoint, timeout=timeout)
    except RekorError:
        temporal.receipts.append(
            ExternalReceipt(
                kind="rekor",
                url=endpoint,
                status="refused",
                observed_at=utc_now(),
                detail="Rekor submit failed",
            )
        )
        save_temporal(pack_dir, temporal)
        raise

    (pack_dir / REKOR_FILE).write_text(
        json.dumps(entry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    # Extract common fields if present (v1/v2 shapes vary)
    log_index = None
    if isinstance(entry, dict):
        log_index = entry.get("logIndex") or entry.get("log_index")
        for _k, v in entry.items():
            if isinstance(v, dict) and "logIndex" in v:
                log_index = v.get("logIndex")
                break

    temporal.rekor = {
        "status": "submitted",
        "url": endpoint,
        "entry_file": REKOR_FILE,
        "log_index": log_index,
        "observed_at": utc_now(),
        "key_alg": "ECDSA_P256",
        "note": (
            "Public Rekor entry for commitment digest signed by dedicated ECDSA key. "
            "Not Ed25519 seal key. Not Fulcio identity. Offline verify needs inclusion material in entry."
        ),
    }
    temporal.receipts.append(
        ExternalReceipt(
            kind="rekor",
            url=endpoint,
            status="submitted",
            observed_at=temporal.rekor["observed_at"],
            inclusion_ref=str(log_index) if log_index is not None else REKOR_FILE,
            detail="rekor_entry.json stored",
        )
    )
    save_temporal(pack_dir, temporal)
    return temporal


def inspect_rekor(pack_dir: Path) -> dict[str, Any]:
    path = Path(pack_dir) / REKOR_FILE
    if not path.is_file():
        return {"ok": False, "status": "unavailable", "error": "no rekor_entry.json"}
    entry = json.loads(path.read_text(encoding="utf-8"))
    # Presence of entry + signature fields = submitted; full offline inclusion
    # verification is version-sensitive — report satisfied only if inclusionProof present.
    has_proof = False
    blob = json.dumps(entry)
    if "inclusionProof" in blob or "inclusion_proof" in blob:
        has_proof = True
    return {
        "ok": True if has_proof else None,
        "status": "satisfied" if has_proof else "submitted_unverified",
        "entry_sha256": sha256_bytes(path.read_bytes()),
        "has_inclusion_proof_field": has_proof,
        "note": (
            "Full RFC6962 inclusion check against Sigstore trusted root is optional follow-up; "
            "presence of proof fields != authentic content."
        ),
    }
