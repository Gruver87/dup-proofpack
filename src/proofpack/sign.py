"""Optional local Ed25519 signature over canonical manifest bytes.

Proves only that a local private key signed the pack. Never authorship /
authentic / human-made. Keys live under the user data dir — never committed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from proofpack import SIG_INVALID, SIG_NONE, SIG_UNSIGNED, SIG_VALID
from proofpack.manifest import Manifest, SignatureBlock, canonical_bytes, finalize_manifest

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    _HAS_CRYPTO = True
except ImportError:  # pragma: no cover - exercised when dep missing
    _HAS_CRYPTO = False


class SignError(Exception):
    pass


@dataclass(frozen=True)
class KeyPairInfo:
    private_key_path: Path
    public_key_hex: str


def crypto_available() -> bool:
    return _HAS_CRYPTO


def default_key_dir() -> Path:
    # Windows: %LOCALAPPDATA%\DUP Labs\ProofPack\keys
    local = Path.home() / "AppData" / "Local" / "DUP Labs" / "ProofPack" / "keys"
    if (Path.home() / "AppData" / "Local").is_dir():
        return local
    return Path.home() / ".proofpack" / "keys"


def _require_crypto() -> None:
    if not _HAS_CRYPTO:
        raise SignError(
            "cryptography package required for local signing "
            "(pip install 'dup-proofpack' / cryptography)"
        )


def generate_keypair(*, key_dir: Path | None = None, force: bool = False) -> KeyPairInfo:
    _require_crypto()
    kd = key_dir or default_key_dir()
    kd.mkdir(parents=True, exist_ok=True)
    priv_path = kd / "ed25519.pem"
    pub_path = kd / "ed25519.pub"
    if priv_path.exists() and not force:
        return load_keypair_info(key_dir=kd)

    private = Ed25519PrivateKey.generate()
    priv_bytes = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub = private.public_key()
    pub_hex = pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    priv_path.write_bytes(priv_bytes)
    try:
        priv_path.chmod(0o600)
    except OSError:
        pass
    pub_path.write_text(pub_hex + "\n", encoding="utf-8")
    meta = {"alg": "ed25519", "public_key_hex": pub_hex, "note": "local only — not a CA"}
    (kd / "keymeta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return KeyPairInfo(private_key_path=priv_path, public_key_hex=pub_hex)


def load_keypair_info(*, key_dir: Path | None = None) -> KeyPairInfo:
    _require_crypto()
    kd = key_dir or default_key_dir()
    priv_path = kd / "ed25519.pem"
    pub_path = kd / "ed25519.pub"
    if not priv_path.is_file():
        raise SignError(f"no local key at {priv_path}; run: proofpack keygen")
    if pub_path.is_file():
        pub_hex = pub_path.read_text(encoding="utf-8").strip()
    else:
        private = _load_private(priv_path)
        pub_hex = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return KeyPairInfo(private_key_path=priv_path, public_key_hex=pub_hex)


def _load_private(path: Path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    raw = path.read_bytes()
    key = load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SignError("private key is not Ed25519")
    return key


def sign_manifest(manifest: Manifest, *, key_dir: Path | None = None) -> Manifest:
    """Attach local signature. Recomputes manifest_sha256 then signs canonical bytes."""
    _require_crypto()
    info = load_keypair_info(key_dir=key_dir)
    finalize_manifest(manifest)
    payload = canonical_bytes(manifest)
    private = _load_private(info.private_key_path)
    sig = private.sign(payload)
    manifest.signature = SignatureBlock(
        alg="ed25519",
        public_key_hex=info.public_key_hex,
        signature_hex=sig.hex(),
    )
    # signature is outside the hashed body; manifest_sha256 stays for the body
    return manifest


def verify_signature(manifest: Manifest) -> str:
    """Return SIG_NONE | SIG_UNSIGNED | SIG_VALID | SIG_INVALID."""
    if manifest.signature is None:
        return SIG_UNSIGNED
    if not _HAS_CRYPTO:
        return SIG_NONE
    sig = manifest.signature
    if not sig.signature_hex or not sig.public_key_hex:
        return SIG_INVALID
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig.public_key_hex))
        pub.verify(bytes.fromhex(sig.signature_hex), canonical_bytes(manifest))
    except Exception:
        return SIG_INVALID
    return SIG_VALID


def add_witness(
    manifest: Manifest,
    *,
    key_dir: Path | None = None,
) -> Manifest:
    """Append a witness signature (second key). Still not authorship proof."""
    _require_crypto()
    info = load_keypair_info(key_dir=key_dir)
    finalize_manifest(manifest)
    payload = canonical_bytes(manifest)
    private = _load_private(info.private_key_path)
    sig = private.sign(payload)
    # refuse same key as primary local signature (weak dual-control)
    if manifest.signature and manifest.signature.public_key_hex == info.public_key_hex:
        raise SignError("refuse: witness key must differ from local signature key")
    for w in manifest.witnesses:
        if w.public_key_hex == info.public_key_hex:
            raise SignError("refuse: witness already present for this public key")
    manifest.witnesses.append(
        SignatureBlock(
            alg="ed25519",
            public_key_hex=info.public_key_hex,
            signature_hex=sig.hex(),
            role="witness",
            note=(
                "Witness key signature. Proves second key possession only — "
                "not authentic / human-made / PASS."
            ),
        )
    )
    return manifest


def load_authorized_witness_keys(path: Path | None) -> set[str] | None:
    """Load allowlist of witness public keys (hex). None = no allowlist filter.

    File formats: JSON list of hex strings, or JSON {\"keys\":[...]}, or one hex per line.
    """
    if path is None:
        return None
    if not path.is_file():
        raise SignError(f"witness allowlist not found: {path}")
    text = path.read_text(encoding="utf-8").strip()
    keys: set[str] = set()
    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        if isinstance(data, list):
            raw = data
        elif isinstance(data, dict):
            raw = data.get("keys") or data.get("authorized") or []
        else:
            raise SignError("witness allowlist JSON must be list or object with keys[]")
        for item in raw:
            keys.add(str(item).strip().lower())
    else:
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                keys.add(line.lower())
    if not keys:
        raise SignError("witness allowlist is empty")
    return keys


def verify_witnesses(
    manifest: Manifest,
    *,
    threshold: int = 0,
    authorized: set[str] | None = None,
) -> dict:
    """Verify witness signatures; optional m-of-n against authorized key set.

    Borrowed from quorum-witness practice: distinct authorized keys only; one
    actor cannot inflate count by repeating the same key.
    """
    if not manifest.witnesses:
        met = threshold <= 0
        return {
            "ok": met,
            "verdict": SIG_UNSIGNED,
            "valid": 0,
            "invalid": 0,
            "authorized_valid": 0,
            "threshold": threshold,
            "quorum_ok": met,
        }
    if not _HAS_CRYPTO:
        return {
            "ok": False,
            "verdict": SIG_NONE,
            "valid": 0,
            "invalid": 0,
            "authorized_valid": 0,
            "threshold": threshold,
            "quorum_ok": False,
        }
    payload = canonical_bytes(manifest)
    valid = 0
    invalid = 0
    authorized_valid_keys: set[str] = set()
    for w in manifest.witnesses:
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(w.public_key_hex))
            pub.verify(bytes.fromhex(w.signature_hex), payload)
            valid += 1
            pk = w.public_key_hex.lower()
            if authorized is None or pk in authorized:
                authorized_valid_keys.add(pk)
        except Exception:
            invalid += 1
    auth_count = len(authorized_valid_keys)
    quorum_ok = True if threshold <= 0 else auth_count >= threshold
    if invalid:
        return {
            "ok": False,
            "verdict": SIG_INVALID,
            "valid": valid,
            "invalid": invalid,
            "authorized_valid": auth_count,
            "threshold": threshold,
            "quorum_ok": False,
        }
    return {
        "ok": quorum_ok,
        "verdict": SIG_VALID if valid else SIG_UNSIGNED,
        "valid": valid,
        "invalid": 0,
        "authorized_valid": auth_count,
        "threshold": threshold,
        "quorum_ok": quorum_ok,
    }
